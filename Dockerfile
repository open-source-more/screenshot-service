FROM node:24-bookworm-slim

# Thư viện hệ thống cho chrome-headless-shell, font (tiếng Việt, emoji) và tini
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates tini unzip \
      fonts-liberation fonts-dejavu-core fonts-noto-color-emoji \
      libasound2 libatk-bridge2.0-0 libatk1.0-0 libcairo2 libcups2 libdbus-1-3 \
      libdrm2 libexpat1 libgbm1 libglib2.0-0 libnspr4 libnss3 libpango-1.0-0 \
      libx11-6 libxcb1 libxcomposite1 libxdamage1 libxext6 libxfixes3 \
      libxkbcommon0 libxrandr2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# chrome-headless-shell: bản Chrome rút gọn chuyên chạy ngầm, nhẹ RAM hơn Chrome đầy đủ.
# Build lại image định kỳ để cập nhật bản vá bảo mật của Chrome.
ARG CHROME_VERSION=stable
RUN npx --no-install @puppeteer/browsers install chrome-headless-shell@${CHROME_VERSION} --path /opt/chrome \
    && ln -s "$(find /opt/chrome -type f -name chrome-headless-shell -perm -u+x | head -n1)" /usr/local/bin/chrome-headless-shell \
    && if ldd /usr/local/bin/chrome-headless-shell | grep "not found"; then exit 1; fi \
    && rm -rf /root/.cache /root/.npm

COPY app.js ./

# Chạy bằng user thường, không phải root
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin app
USER app

ENV NODE_ENV=production \
    PORT=3000 \
    CHROME_PATH=/usr/local/bin/chrome-headless-shell \
    XDG_CONFIG_HOME=/tmp/.config \
    XDG_CACHE_HOME=/tmp/.cache

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["node", "-e", "fetch('http://127.0.0.1:'+process.env.PORT+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

# tini dọn tiến trình con của Chrome, chuyển tiếp tín hiệu tắt
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "--max-old-space-size=192", "app.js"]
