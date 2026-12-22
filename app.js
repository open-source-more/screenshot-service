'use strict';

/**
 * Screenshot service — bản tối ưu cho máy RAM thấp (~2GB) và có chặn SSRF.
 *
 * Điểm chính:
 *  - Dùng chung 1 Chrome, mỗi lượt chụp mở 1 phiên ẩn danh riêng rồi đóng ngay.
 *  - Hàng đợi chờ trực tiếp: tối đa MAX_CONCURRENT lượt chụp cùng lúc, còn lại chờ tới lượt.
 *  - Mọi kết nối mạng của Chrome đi qua một proxy nội bộ; proxy tự tra DNS và
 *    chặn địa chỉ nội bộ (localhost, 10.x, 172.16-31.x, 192.168.x, 169.254.x ...).
 *    Chặn được cả chuyển hướng (redirect), iframe, ảnh, fetch, WebSocket và DNS rebinding.
 */

const http = require('node:http');
const net = require('node:net');
const dns = require('node:dns').promises;
const crypto = require('node:crypto');
const express = require('express');
const puppeteer = require('puppeteer-core');

// ---------------------------------------------------------------------------
// Cấu hình (qua biến môi trường)
// ---------------------------------------------------------------------------
const int = (name, def) => {
    const n = Number.parseInt(process.env[name], 10);
    return Number.isFinite(n) ? n : def;
};

const CONFIG = {
    port: int('PORT', 3000),
    chromePath: process.env.CHROME_PATH || '/usr/local/bin/chrome-headless-shell',
    apiKey: process.env.API_KEY || '',
    maxConcurrent: Math.max(1, int('MAX_CONCURRENT', 2)),
    maxQueue: Math.max(0, int('MAX_QUEUE', 10)),
    queueTimeoutMs: int('QUEUE_TIMEOUT_MS', 30000),
    navTimeoutMs: int('NAV_TIMEOUT_MS', 20000),
    jobTimeoutMs: int('JOB_TIMEOUT_MS', 35000),
    restartAfter: Math.max(1, int('BROWSER_RESTART_AFTER', 100)),
    // 2560: newzen-api chụp thumbnail template ở 2133x1200
    maxWidth: int('MAX_WIDTH', 2560),
    maxHeight: int('MAX_HEIGHT', 3000),
    allowPrivate: process.env.ALLOW_PRIVATE_NETWORKS === '1',
    extraBlocked: process.env.EXTRA_BLOCKED_CIDRS || '',
    // Cổng được phép kết nối. Mặc định chỉ 80/443 (cổng công khai) để không thể
    // dùng IP của server đi vào các cổng quản trị được tường lửa nơi khác cho phép.
    // "*" = mọi cổng.
    allowedPorts: (process.env.ALLOWED_PORTS || '80,443').trim(),
    // Chỉ các IP/dải này được gọi API (trống = ai cũng gọi được).
    allowedClients: process.env.ALLOWED_CLIENT_IPS || '',
    // Lấy IP thật từ header CF-Connecting-IP (Cloudflare Tunnel). Chỉ an toàn khi
    // cổng dịch vụ KHÔNG mở thẳng ra Internet (mặc định compose chỉ nghe 127.0.0.1).
    trustCfHeader: process.env.TRUST_CF_CONNECTING_IP !== '0',
};

// Loại tài nguyên không cần cho ảnh chụp -> bỏ để đỡ RAM/băng thông.
const BLOCKED_RESOURCE_TYPES = new Set(['media', 'eventsource', 'texttrack', 'manifest']);

// ---------------------------------------------------------------------------
// Chặn địa chỉ nội bộ (chống SSRF)
// ---------------------------------------------------------------------------
const blockList = new net.BlockList();
[
    ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
    ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
    ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
    ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
].forEach(([ip, prefix]) => blockList.addSubnet(ip, prefix, 'ipv4'));
[
    // Lưu ý: KHÔNG thêm ::ffff:0:0/96 — BlockList của Node tự đối chiếu địa chỉ
    // IPv4-mapped (::ffff:127.0.0.1) với các luật IPv4 ở trên; thêm vào sẽ chặn mọi IPv4.
    ['::', 96],            // ::, ::1 và IPv4-compatible
    ['64:ff9b::', 96], ['64:ff9b:1::', 48], // NAT64
    ['100::', 64], ['2001::', 32], ['2001:db8::', 32], ['2002::', 16],
    ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8],
].forEach(([ip, prefix]) => blockList.addSubnet(ip, prefix, 'ipv6'));

// Thêm dải tuỳ ý, ví dụ IP public của chính server: EXTRA_BLOCKED_CIDRS="1.2.3.4/32,5.6.7.0/24"
for (const raw of CONFIG.extraBlocked.split(',').map((s) => s.trim()).filter(Boolean)) {
    const [ip, prefix] = raw.split('/');
    const type = net.isIPv4(ip) ? 'ipv4' : net.isIPv6(ip) ? 'ipv6' : null;
    if (!type) throw new Error(`EXTRA_BLOCKED_CIDRS không hợp lệ: ${raw}`);
    if (prefix === undefined) blockList.addAddress(ip, type);
    else blockList.addSubnet(ip, Number(prefix), type);
}

const ALLOWED_PORTS = CONFIG.allowedPorts === '*'
    ? null
    : new Set(CONFIG.allowedPorts.split(',').map((s) => Number(s.trim())).filter(Boolean));
const isAllowedPort = (port) => !ALLOWED_PORTS || ALLOWED_PORTS.has(Number(port));

function isBlockedIp(ip) {
    if (ip.includes('%')) return true; // IPv6 có zone id -> link-local
    const type = net.isIPv4(ip) ? 'ipv4' : net.isIPv6(ip) ? 'ipv6' : null;
    if (!type) return true;
    return blockList.check(ip, type);
}

// Danh sách IP được phép gọi API
const clientAllowList = new net.BlockList();
const clientAllowEntries = CONFIG.allowedClients.split(',').map((x) => x.trim()).filter(Boolean);
for (const raw of clientAllowEntries) {
    const [ip, prefix] = raw.split('/');
    const type = net.isIPv4(ip) ? 'ipv4' : net.isIPv6(ip) ? 'ipv6' : null;
    if (!type) throw new Error(`ALLOWED_CLIENT_IPS không hợp lệ: ${raw}`);
    if (prefix === undefined) clientAllowList.addAddress(ip, type);
    else clientAllowList.addSubnet(ip, Number(prefix), type);
}

function clientIp(req) {
    const cf = CONFIG.trustCfHeader ? req.get('cf-connecting-ip') : '';
    const ip = (cf || req.socket.remoteAddress || '').trim();
    return ip.replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/, '');
}

function isClientAllowed(ip) {
    if (!clientAllowEntries.length) return true;
    const type = net.isIPv4(ip) ? 'ipv4' : net.isIPv6(ip) ? 'ipv6' : null;
    return Boolean(type) && clientAllowList.check(ip, type);
}

class BlockedError extends Error {}
class JobTimeoutError extends Error {}

const withTimeout = (promise, ms, ErrorClass = Error) => {
    let timer;
    return Promise.race([
        promise,
        new Promise((_, reject) => {
            timer = setTimeout(() => reject(new ErrorClass('timeout')), ms);
        }),
    ]).finally(() => clearTimeout(timer));
};

/**
 * Tra DNS và trả về 1 địa chỉ an toàn để kết nối.
 * Nếu BẤT KỲ địa chỉ nào trỏ vào mạng nội bộ -> từ chối (BlockedError).
 */
async function resolveSafe(hostname) {
    const host = hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(host)) {
        if (!CONFIG.allowPrivate && isBlockedIp(host)) throw new BlockedError(host);
        return { address: host, family: net.isIP(host) };
    }
    const addrs = await withTimeout(dns.lookup(host, { all: true, verbatim: true }), 5000);
    if (!addrs.length) throw new Error('no address');
    if (!CONFIG.allowPrivate && addrs.some((a) => isBlockedIp(a.address))) {
        throw new BlockedError(host);
    }
    return addrs[0];
}

// ---------------------------------------------------------------------------
// Proxy nội bộ: Chrome bắt buộc đi qua đây, chỉ nghe trên 127.0.0.1
// ---------------------------------------------------------------------------
const HOP_BY_HOP = ['connection', 'proxy-connection', 'keep-alive', 'proxy-authorization',
    'proxy-authenticate', 'te', 'trailer', 'upgrade'];

const stripHopHeaders = (headers) => {
    const out = { ...headers };
    for (const h of HOP_BY_HOP) delete out[h];
    return out;
};

// Proxy gắn header này khi chặn, để biết trang chính bị chặn (vd. redirect vào nội bộ).
const BLOCKED_HEADER = { 'x-screenshot-blocked': '1' };

const proxyServer = http.createServer(async (req, res) => {
    // HTTP thường: Chrome gửi URL đầy đủ, ví dụ "GET http://site/path"
    let target;
    try {
        target = new URL(req.url);
    } catch {
        res.writeHead(400).end();
        return;
    }
    if (target.protocol !== 'http:') {
        res.writeHead(400).end();
        return;
    }
    if (!isAllowedPort(target.port || 80)) {
        res.writeHead(403, BLOCKED_HEADER).end();
        return;
    }
    let addr;
    try {
        addr = await resolveSafe(target.hostname);
    } catch {
        res.writeHead(403, BLOCKED_HEADER).end();
        return;
    }
    const upstream = http.request({
        host: addr.address,
        family: addr.family,
        port: target.port || 80,
        method: req.method,
        path: target.pathname + target.search,
        headers: stripHopHeaders(req.headers),
        timeout: 30000,
    }, (up) => {
        res.writeHead(up.statusCode, stripHopHeaders(up.headers));
        up.pipe(res);
    });
    upstream.on('timeout', () => upstream.destroy());
    upstream.on('error', () => res.destroy());
    req.pipe(upstream);
});

proxyServer.on('connect', async (req, clientSocket, head) => {
    // HTTPS / WebSocket: "CONNECT host:port"
    clientSocket.on('error', () => {});
    const m = /^(\[[0-9a-fA-F:.]+\]|[^:[\]/\s]+):(\d{1,5})$/.exec(req.url || '');
    const port = m ? Number(m[2]) : 0;
    if (!m || port < 1 || port > 65535) {
        clientSocket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
        return;
    }
    if (!isAllowedPort(port)) {
        clientSocket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
        return;
    }
    let addr;
    try {
        addr = await resolveSafe(m[1]);
    } catch {
        clientSocket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
        return;
    }
    const upstream = net.connect({ host: addr.address, port, family: addr.family });
    upstream.setTimeout(30000, () => upstream.destroy());
    upstream.on('connect', () => {
        upstream.setTimeout(0);
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
    });
    upstream.on('error', () => clientSocket.destroy());
    clientSocket.on('close', () => upstream.destroy());
});

// ---------------------------------------------------------------------------
// Quản lý Chrome: dùng chung, tự khởi động lại sau N lượt hoặc khi bị treo/chết
// ---------------------------------------------------------------------------
let proxyPort = 0;
let current = null; // { promise, uses, active, retired }

function chromeArgs() {
    return [
        // Docker mặc định không cho Chrome dựng sandbox riêng; bù lại container
        // chạy user thường + read-only + bỏ hết quyền (xem docker-compose.yml).
        '--no-sandbox',
        `--proxy-server=http://127.0.0.1:${proxyPort}`,
        '--proxy-bypass-list=<-loopback>', // localhost cũng phải đi qua proxy (để bị chặn)
        '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
        '--disable-dev-shm-usage',
        '--disable-gpu',
        '--hide-scrollbars',
        '--mute-audio',
        '--autoplay-policy=user-gesture-required',
        '--no-first-run',
        '--no-default-browser-check',
        '--disable-extensions',
        '--disable-default-apps',
        '--disable-sync',
        '--disable-breakpad',
        '--disable-background-networking',
        '--disable-component-update',
        '--disable-domain-reliability',
        '--disable-notifications',
        '--disable-renderer-backgrounding',
        '--disable-background-timer-throttling',
        '--disable-backgrounding-occluded-windows',
        '--metrics-recording-only',
        '--password-store=basic',
        '--use-mock-keychain',
        // Không tách iframe ra tiến trình riêng -> tiết kiệm RAM rõ rệt
        '--disable-features=site-per-process,IsolateOrigins,Translate,MediaRouter,OptimizationHints',
        // Giới hạn bộ nhớ JS của mỗi trang
        '--js-flags=--max-old-space-size=256',
    ];
}

function launchHandle() {
    const handle = { uses: 0, active: 0, retired: false };
    handle.promise = puppeteer.launch({
        headless: 'shell',
        executablePath: CONFIG.chromePath,
        args: chromeArgs(),
        pipe: true, // không mở cổng debug
        protocolTimeout: 30000,
        handleSIGINT: false,
        handleSIGTERM: false,
        handleSIGHUP: false,
    }).then((browser) => {
        browser.on('disconnected', () => { handle.retired = true; });
        return browser;
    });
    handle.promise.catch((err) => {
        handle.retired = true;
        console.error('Không mở được Chrome:', err.message);
    });
    return handle;
}

function acquireBrowser() {
    if (!current || current.retired) current = launchHandle();
    const handle = current;
    handle.uses++;
    handle.active++;
    if (handle.uses >= CONFIG.restartAfter) handle.retired = true;
    return handle;
}

async function closeBrowser(handle, force) {
    const browser = await handle.promise.catch(() => null);
    if (!browser) return;
    if (force) {
        browser.process()?.kill('SIGKILL');
        return;
    }
    try {
        await withTimeout(browser.close(), 5000);
    } catch {
        browser.process()?.kill('SIGKILL');
    }
}

async function releaseBrowser(handle, force) {
    handle.active--;
    if (force) handle.retired = true;
    if (handle.retired && (force || handle.active === 0)) {
        if (current === handle) current = null;
        await closeBrowser(handle, force);
    }
}

// ---------------------------------------------------------------------------
// Hàng đợi chờ trực tiếp
// ---------------------------------------------------------------------------
let running = 0;
const waiting = [];

/** Trả về 'ok' | 'full' | 'timeout' | 'gone' */
function acquireSlot(res) {
    if (running < CONFIG.maxConcurrent) {
        running++;
        return Promise.resolve('ok');
    }
    if (waiting.length >= CONFIG.maxQueue) return Promise.resolve('full');
    return new Promise((resolve) => {
        const item = {};
        const remove = () => {
            const i = waiting.indexOf(item);
            if (i !== -1) waiting.splice(i, 1);
        };
        const finish = (result) => {
            clearTimeout(timer);
            res.off('close', onClose);
            resolve(result);
        };
        const onClose = () => { remove(); finish('gone'); };
        const timer = setTimeout(() => { remove(); finish('timeout'); }, CONFIG.queueTimeoutMs);
        item.grant = () => finish('ok');
        res.on('close', onClose);
        waiting.push(item);
    });
}

function releaseSlot() {
    const next = waiting.shift();
    if (next) next.grant(); // chuyển chỗ trực tiếp cho người đang chờ
    else running--;
}

// ---------------------------------------------------------------------------
// Chụp ảnh
// ---------------------------------------------------------------------------
async function takeScreenshot({ url, width, height, quality }) {
    const handle = acquireBrowser();
    let context = null;

    const job = (async () => {
        const browser = await handle.promise;
        context = await browser.createBrowserContext();
        const page = await context.newPage();
        page.setDefaultTimeout(CONFIG.navTimeoutMs);
        await page.setViewport({ width, height, deviceScaleFactor: 1 });
        await page.setRequestInterception(true);
        page.on('request', (r) => {
            const action = BLOCKED_RESOURCE_TYPES.has(r.resourceType()) ? r.abort() : r.continue();
            action.catch(() => {});
        });
        try {
            const response = await page.goto(url.href, { waitUntil: 'load', timeout: CONFIG.navTimeoutMs });
            if (response && response.headers()['x-screenshot-blocked']) throw new BlockedError(url.hostname);
        } catch (err) {
            // Trang tải mãi không xong: vẫn chụp phần đã hiển thị.
            if (err.name !== 'TimeoutError' || page.url() === 'about:blank') throw err;
        }
        return page.screenshot({ type: 'webp', quality });
    })();
    job.catch(() => {});

    let force = false;
    try {
        return await withTimeout(job, CONFIG.jobTimeoutMs, JobTimeoutError);
    } catch (err) {
        if (err instanceof JobTimeoutError) force = true; // trang bị treo -> giết Chrome
        throw err;
    } finally {
        if (context && !force) {
            try {
                await withTimeout(context.close(), 5000);
            } catch {
                force = true;
            }
        }
        await releaseBrowser(handle, force);
    }
}

// ---------------------------------------------------------------------------
// HTTP API
// ---------------------------------------------------------------------------
const sha256 = (s) => crypto.createHash('sha256').update(s).digest();

function checkApiKey(req) {
    if (!CONFIG.apiKey) return true;
    const given = String(req.get('x-api-key') || req.query.key || '');
    return crypto.timingSafeEqual(sha256(given), sha256(CONFIG.apiKey));
}

const clampInt = (value, def, min, max) => {
    const n = Number.parseInt(value, 10);
    if (!Number.isFinite(n)) return def;
    return Math.min(Math.max(n, min), max);
};

function parseInput(query) {
    if (typeof query.url !== 'string' || !query.url || query.url.length > 2048) {
        return { error: 'url not found' };
    }
    let url;
    try {
        url = new URL(query.url);
    } catch {
        return { error: 'url invalid' };
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return { error: 'url invalid' };
    if (url.username || url.password) return { error: 'url invalid' };
    if (!isAllowedPort(url.port || (url.protocol === 'https:' ? 443 : 80))) {
        return { error: 'port not allowed' };
    }
    return {
        url,
        width: clampInt(query.width, 800, 100, CONFIG.maxWidth),
        height: clampInt(query.height, 1000, 100, CONFIG.maxHeight),
        quality: clampInt(query.quality, 80, 10, 100),
    };
}

const app = express();
app.disable('x-powered-by');
app.disable('etag');

app.get('/health', (req, res) => res.json({ ok: true }));

app.get('/screenshot', async (req, res) => {
    const ip = clientIp(req);
    if (!isClientAllowed(ip)) {
        console.log(`DENY client ${ip}`);
        return res.status(403).send('forbidden');
    }
    if (!checkApiKey(req)) return res.status(401).send('unauthorized');

    const input = parseInput(req.query);
    if (input.error) return res.status(400).send(input.error);

    // Kiểm tra sớm để báo lỗi rõ ràng; proxy vẫn kiểm tra lại mọi kết nối.
    try {
        await resolveSafe(input.url.hostname);
    } catch (err) {
        return err instanceof BlockedError
            ? res.status(403).send('url not allowed')
            : res.status(400).send('url invalid');
    }

    const slot = await acquireSlot(res);
    if (slot === 'gone') return undefined;
    if (slot !== 'ok') return res.status(503).set('Retry-After', '5').send('server busy');

    const started = Date.now();
    try {
        const image = await takeScreenshot(input);
        console.log(`OK ${input.url.hostname} ${Date.now() - started}ms`);
        if (!res.destroyed) {
            res.set('Cache-Control', 'no-store').type('image/webp').send(Buffer.from(image));
        }
    } catch (err) {
        console.log(`FAIL ${input.url.hostname} ${Date.now() - started}ms ${err.message.split('\n')[0]}`);
        if (!res.headersSent && !res.destroyed) {
            if (err instanceof JobTimeoutError) res.status(504).send('timeout');
            else if (err instanceof BlockedError) res.status(403).send('url not allowed');
            else res.status(502).send('could not load url');
        }
    } finally {
        releaseSlot();
    }
    return undefined;
});

// ---------------------------------------------------------------------------
// Khởi động / tắt
// ---------------------------------------------------------------------------
let server;

proxyServer.listen(0, '127.0.0.1', () => {
    proxyPort = proxyServer.address().port;
    server = app.listen(CONFIG.port, () => {
        console.log(`Listening on port ${CONFIG.port}`);
    });
    server.requestTimeout = CONFIG.queueTimeoutMs + CONFIG.jobTimeoutMs + 30000;
    server.headersTimeout = 15000;
});

async function shutdown() {
    console.log('Shutting down...');
    server?.close();
    proxyServer.close();
    if (current) await closeBrowser(current, false);
    process.exit(0);
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
