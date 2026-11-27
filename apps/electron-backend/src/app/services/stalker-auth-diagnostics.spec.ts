import { ipcMain } from 'electron';
import {
    beginStalkerRequestDiagnostic,
    registerStalkerAuthDiagnosticEvents,
} from './stalker-auth-diagnostics';

jest.mock('electron', () => ({ ipcMain: { on: jest.fn() } }));

const operationId = '55555555-5555-4555-8555-555555555555';
const playbackId = '66666666-6666-4666-8666-666666666666';
const portal = 'https://synthetic-portal.example.test/server/load.php';
const media = 'https://synthetic-media.example.test/channel.m3u8';
const playbackUrl = `${media}?token=synthetic-media-token`;

describe('Stalker authentication diagnostic output', () => {
    const originalFlag = process.env.IPTVNATOR_STALKER_AUTH_DIAG;
    let log: jest.SpyInstance;

    beforeEach(() => {
        process.env.IPTVNATOR_STALKER_AUTH_DIAG = '1';
        log = jest.spyOn(console, 'log').mockImplementation();
        jest.mocked(ipcMain.on).mockClear();
    });

    afterEach(() => {
        if (originalFlag === undefined)
            delete process.env.IPTVNATOR_STALKER_AUTH_DIAG;
        else process.env.IPTVNATOR_STALKER_AUTH_DIAG = originalFlag;
        log.mockRestore();
    });

    function listen() {
        registerStalkerAuthDiagnosticEvents();
        const [, listener] = jest.mocked(ipcMain.on).mock.calls[0];
        return (senderId: number, ...args: unknown[]) =>
            listener(
                { sender: { id: senderId } } as Electron.IpcMainEvent,
                ...args
            );
    }

    function records() {
        return log.mock.calls.map(([line]) =>
            JSON.parse(line.slice(line.indexOf('{')))
        );
    }

    it('does no work unless opted in', () => {
        delete process.env.IPTVNATOR_STALKER_AUTH_DIAG;
        registerStalkerAuthDiagnosticEvents();
        expect(
            beginStalkerRequestDiagnostic(9, {
                url: portal,
                params: { action: 'handshake' },
            })
        ).toBeUndefined();
        expect(ipcMain.on).not.toHaveBeenCalled();
        expect(log).not.toHaveBeenCalled();
    });

    it('separates a body-based watchdog failure from a later media 403', () => {
        const send = listen();
        const diagnostic = {
            operationId,
            sessionGeneration: 3,
            authAttempt: 1,
        };
        beginStalkerRequestDiagnostic(9, {
            url: portal,
            params: { action: 'get_events', token: 'synthetic-portal-token' },
            diagnostic,
        })?.response(200, 'Authorization failed.');
        beginStalkerRequestDiagnostic(9, {
            url: portal,
            params: { action: 'create_link', cmd: media },
            diagnostic: { ...diagnostic, sessionGeneration: 4 },
        })?.response(200, { js: { cmd: '?token=synthetic-media-token' } });
        send(9, 'playback-started', playbackId, playbackUrl);
        send(9, 'hls-forbidden', playbackId, 'level', 'api_closed');
        send(9, 'hls-forbidden', playbackId, 'level', 'api_closed');

        expect(records()).toEqual([
            expect.objectContaining({
                event: 'watchdog_ping_start',
                sessionGeneration: 3,
            }),
            expect.objectContaining({
                event: 'watchdog_ping_auth_failed',
                httpStatus: 200,
            }),
            expect.objectContaining({
                event: 'playback_link_requested',
                sessionGeneration: 4,
            }),
            expect.objectContaining({
                event: 'playback_link_issued',
                httpStatus: 200,
            }),
            expect.objectContaining({
                event: 'hls_first_403',
                operationId,
                playbackId,
                linked: true,
                sessionGeneration: 4,
                httpStatus: 403,
                stage: 'level',
                denialReason: 'api_closed',
                sincePlaybackLinkMs: expect.any(Number),
                sincePlaybackStartMs: expect.any(Number),
            }),
        ]);
        expect(JSON.stringify(log.mock.calls)).not.toMatch(
            /example\.test|synthetic-|Authorization failed/
        );
    });

    it('reports the last watchdog for the matching source at the observed media failure', () => {
        jest.useFakeTimers();
        try {
            const send = listen();
            const sourceTraceId = '77777777-7777-4777-8777-777777777777';
            const periodicOperation = '88888888-8888-4888-8888-888888888888';
            const init = beginStalkerRequestDiagnostic(9, {
                url: portal,
                params: { type: 'watchdog', action: 'get_events' },
                diagnostic: {
                    sourceTraceId,
                    sessionGeneration: 3,
                    watchdogPhase: 'init',
                },
            });
            init?.response(200, { js: {} });
            beginStalkerRequestDiagnostic(9, {
                url: portal,
                params: { action: 'create_link' },
                diagnostic: {
                    operationId,
                    sourceTraceId,
                    sessionGeneration: 3,
                },
            })?.response(200, { js: { cmd: playbackUrl } });
            send(9, 'playback-started', playbackId, playbackUrl);
            jest.advanceTimersByTime(120_000);
            beginStalkerRequestDiagnostic(9, {
                url: portal,
                params: { type: 'watchdog', action: 'get_events' },
                diagnostic: {
                    operationId: periodicOperation,
                    sourceTraceId,
                    sessionGeneration: 4,
                    watchdogPhase: 'periodic',
                    watchdogPeriodSeconds: 120,
                },
            })?.response(200, { js: {} });

            jest.advanceTimersByTime(600);
            beginStalkerRequestDiagnostic(10, {
                url: portal,
                params: { type: 'watchdog', action: 'get_events' },
                diagnostic: { sourceTraceId, sessionGeneration: 99 },
            });
            send(9, 'hls-forbidden', playbackId, 'level', 'api_closed');
            expect(records().at(-1)).toMatchObject({
                event: 'hls_first_403',
                operationId,
                sourceTraceId,
                sessionGeneration: 3,
                lastWatchdogOperationId: periodicOperation,
                lastWatchdogSessionGeneration: 4,
                sinceWatchdogStartMs: 600,
                sincePlaybackLinkMs: 120_600,
            });
        } finally {
            jest.useRealTimers();
        }
    });

    it('does not correlate across renderers and allowlists all IPC fields', () => {
        const send = listen();
        beginStalkerRequestDiagnostic(9, {
            url: portal,
            params: { action: 'create_link', cmd: media },
        })?.response(200, { js: { cmd: playbackUrl } });
        send(
            10,
            'session',
            'session_created',
            {
                operationId: 'synthetic-portal-token',
                sessionGeneration: 'secret',
                raw: portal,
                authAttempt: -1,
                renewalAttempted: 'secret',
                sourceTraceId: playbackUrl,
                watchdogPhase: portal,
                watchdogPeriodSeconds: 99999,
                watchdogTimeslotSeconds: -1,
                cachedSessionGeneration: 'secret',
                cachedTokenRetired: 'secret',
                usedRepairOverride: 'secret',
            },
            playbackUrl
        );
        send(10, 'playback-started', playbackId, playbackUrl);
        send(10, 'hls-forbidden', playbackId, portal, playbackUrl);
        const [, , session, hls] = records();
        expect(session).toEqual({
            timestamp: expect.any(String),
            elapsedMs: expect.any(Number),
            event: 'session_created',
            operation: 'other',
        });
        expect(hls).toMatchObject({
            linked: false,
            denialReason: 'other',
            stage: 'unknown',
        });
        expect(hls.operationId).toBeUndefined();
        expect(JSON.stringify(log.mock.calls)).not.toMatch(
            /example\.test|synthetic-|secret/
        );
    });
});
