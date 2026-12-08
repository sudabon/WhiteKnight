FROM mcr.microsoft.com/playwright:v1.65.2-noble@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5
WORKDIR /e2e
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY test/e2e/ui/ ./ui/
CMD ["npx", "playwright", "test", "--config", "/e2e/ui/playwright.config.ts"]
