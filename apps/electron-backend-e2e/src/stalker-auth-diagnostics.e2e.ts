import { createServer, request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
    addStalkerPortal,
    closeElectronApp,
    expect,
    launchElectronApp,
    resetMockServers,
    stalkerMockServer,
    test,
    waitForStalkerCatalog,
} from './electron-test-fixtures';
import { configureLiveFormat } from './xtream-live-format.fixture';

const macAddress = '00:1A:79:00:00:03';
const mediaToken = 'synthetic-diagnostic-token';

async function startDiagnosticPortal() {
    const server = createServer((req, res) => {
        const url = new URL(req.url ?? '/', 'http://localhost');
        const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
        if (url.searchParams.get('action') === 'create_link') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
                JSON.stringify({
                    js: {
                        cmd: `${origin}/diagnostic/master.m3u8?token=${mediaToken}`,
                    },
                })
            );
            return;
        }
        if (url.pathname.startsWith('/diagnostic/')) {
            res.setHeader('Access-Control-Allow-Origin', '*');
            res.setHeader('Access-Control-Expose-Headers', 'x-deny-reason');
            if (url.pathname.endsWith('/master.m3u8')) {
                res.writeHead(200, {
                    'Content-Type': 'application/vnd.apple.mpegurl',
                });
                res.end(
                    '#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=100000\nlevel.m3u8\n'
                );
            } else {
                res.writeHead(403, { 'x-deny-reason': 'api_closed' });
                res.end('Synthetic media session refused');
            }
            return;
        }

        const upstream = httpRequest(
            stalkerMockServer,
            {
                path: url.pathname + url.search,
                method: req.method,
                headers: req.headers,
            },
            (response) => {
                res.writeHead(response.statusCode ?? 502, response.headers);
                response.pipe(res);
            }
        );
        upstream.on('error', () => res.writeHead(502).end());
        req.pipe(upstream);
    });
    await new Promise<void>((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
    });
    return {
        origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
        close: () =>
            new Promise<void>((resolve) => server.close(() => resolve())),
    };
}

test('@electron @stalker links a sanitized HLS denial to the Stalker playback link', async ({
    dataDir,
    request,
}) => {
    test.setTimeout(90_000);
    await resetMockServers(request, ['stalker']);
    const portal = await startDiagnosticPortal();
    try {
        const app = await launchElectronApp(dataDir, {
            args:
                process.platform === 'linux'
                    ? ['--disable-setuid-sandbox']
                    : [],
            env: { IPTVNATOR_STALKER_AUTH_DIAG: '1' },
        });
        let output = '';
        const capture = (chunk: Buffer) => {
            output += chunk.toString();
        };
        const stdout = app.electronApp.process().stdout;
        stdout?.on('data', capture);
        const diagnosticLines = () =>
            output
                .split('\n')
                .filter((line) => line.startsWith('[IPTV-AUTH-DIAG] '));
        const records = () =>
            diagnosticLines()
                .filter((line) => line.endsWith('}'))
                .map((line) => JSON.parse(line.slice(line.indexOf('{'))));
        try {
            const page = app.mainWindow;
            expect(
                await page.evaluate(() => 'stalkerAuthDiagnostics' in window)
            ).toBe(true);
            await configureLiveFormat(page, 'html5');
            await addStalkerPortal(page, {
                macAddress,
                portalUrl: `${portal.origin}/stalker_portal/server/load.php`,
            });
            await waitForStalkerCatalog(page);
            await page.getByRole('link', { name: /live|itv/i }).click();
            await page.locator('.category-item').first().click();
            await page.getByTestId('channel-item').first().click();
            await expect(page.locator('app-html-video-player')).toBeAttached();

            await expect
                .poll(
                    () =>
                        records().find(
                            ({ event }) => event === 'hls_first_403'
                        ),
                    {
                        timeout: 40_000,
                    }
                )
                .toMatchObject({
                    linked: true,
                    stage: 'level',
                    httpStatus: 403,
                    denialReason: 'api_closed',
                    operationId: expect.any(String),
                    sincePlaybackLinkMs: expect.any(Number),
                    sinceWatchdogStartMs: expect.any(Number),
                    lastWatchdogOperationId: expect.any(String),
                    sourceTraceId: expect.any(String),
                });

            const events = records();
            const media = events.find(({ event }) => event === 'hls_first_403');
            expect(events).toContainEqual(
                expect.objectContaining({
                    event: 'playback_link_issued',
                    operationId: media.operationId,
                    sessionGeneration: media.sessionGeneration,
                })
            );
            expect(events).toContainEqual(
                expect.objectContaining({ event: 'handshake_success' })
            );
            expect(events).toContainEqual(
                expect.objectContaining({
                    event: 'watchdog_ping_success',
                    operationId: media.lastWatchdogOperationId,
                    sourceTraceId: media.sourceTraceId,
                    sessionGeneration: media.lastWatchdogSessionGeneration,
                    watchdogPhase: 'init',
                })
            );
            expect(
                events.filter(({ event }) => event === 'hls_first_403')
            ).toHaveLength(1);
            expect(diagnosticLines().join('\n')).not.toMatch(
                /127\.0\.0\.1|https?:\/\/|server\/load\.php|synthetic-diagnostic-token|00:1A:79/i
            );
        } finally {
            stdout?.off('data', capture);
            await closeElectronApp(app);
        }
    } finally {
        await portal.close();
    }
});
