# Introduction
Screenshot service is a simple tool written in Node.js. It uses Puppeteer
(chrome-headless-shell) to capture websites and runs on Docker.
It is tuned for small servers (~2GB RAM) and blocks requests to internal networks (SSRF).

## Authors
- [@khuongdevcui](https://www.facebook.com/KhuongLaptop)

## API Reference

#### Screenshot website

```http
GET /screenshot
```

| Parameter | Type      | Description |
| :-------- | :-------- | :---------- |
| `url`     | `string`  | **Required**. http/https URL of the website you want to capture |
| `width`   | `integer` | Viewport width, **default 800**, max `MAX_WIDTH` (2560) |
| `height`  | `integer` | Viewport height, **default 1000**, max `MAX_HEIGHT` (3000) |
| `quality` | `integer` | WebP quality 10–100, **default 80** |
| `key`     | `string`  | API key (or header `X-API-Key`) — only when `API_KEY` is set |

Response: `image/webp`.

| Status | Meaning |
| :----- | :------ |
| 200 | Image |
| 400 | Missing / invalid url |
| 401 | Wrong API key |
| 403 | URL points to an internal / blocked address |
| 502 | Page could not be loaded |
| 503 | Server busy (queue full or waited too long) — retry later |
| 504 | Page took too long |

`GET /health` → `{"ok":true}`

## Configuration (environment variables)

| Name | Default | Description |
| :--- | :------ | :---------- |
| `PORT` | 3000 | Listen port |
| `API_KEY` | (empty) | If set, every request must send this key |
| `MAX_WIDTH` / `MAX_HEIGHT` | 2560 / 3000 | Largest viewport allowed (bigger values are clamped) |
| `MAX_CONCURRENT` | 2 | Screenshots running at the same time |
| `MAX_QUEUE` | 10 | Requests allowed to wait; more → 503 |
| `QUEUE_TIMEOUT_MS` | 30000 | Max wait in queue |
| `NAV_TIMEOUT_MS` | 20000 | Max page load time (after that, capture what is shown) |
| `JOB_TIMEOUT_MS` | 35000 | Hard limit per screenshot; Chrome is restarted if exceeded |
| `BROWSER_RESTART_AFTER` | 100 | Restart Chrome after N screenshots to free memory |
| `EXTRA_BLOCKED_CIDRS` | (empty) | Extra blocked ranges, e.g. the server's own public IP `1.2.3.4/32` |
| `ALLOWED_CLIENT_IPS` | (empty) | Only these client IPs/CIDRs may call the API, e.g. `113.161.88.249,103.150.124.206` (empty = anyone) |
| `TRUST_CF_CONNECTING_IP` | 1 | Read the real client IP from `CF-Connecting-IP` (Cloudflare Tunnel). Set `0` if the port is exposed directly to the Internet |
| `ALLOWED_PORTS` | 80,443 | Ports Chrome may connect to (`*` = any). Keeps admin ports that trust this server's IP unreachable |
| `ALLOW_PRIVATE_NETWORKS` | (empty) | Set `1` to allow internal addresses (only for trusted, private use) |

## Usage

```bash
docker compose up -d --build
# or
docker build -t screenshot_service .
docker run -d --init -p 8080:3000 --memory=1200m --shm-size=256m \
  --read-only --tmpfs /tmp:size=256m --cap-drop=ALL \
  --security-opt no-new-privileges:true screenshot_service
```

Then open `http://localhost:8080/screenshot?url=https://example.com`.

Rebuild the image regularly (`docker compose build --pull`) to get Chrome security updates.
