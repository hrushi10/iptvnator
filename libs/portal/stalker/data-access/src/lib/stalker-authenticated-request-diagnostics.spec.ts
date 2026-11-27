import type { Playlist } from '@iptvnator/shared/interfaces';
import type { DataService } from '@iptvnator/services';
import { StalkerAuthenticatedRequestClient } from './stalker-authenticated-request-client';
import { StalkerTokenCache } from './stalker-token-cache';

describe('Stalker request diagnostic generations', () => {
    const playlist = {
        _id: 'synthetic',
        portalUrl: 'https://portal.example.test/server/load.php',
        macAddress: '00:1A:79:AA:BB:CC',
        isFullStalkerPortal: true,
    } as Playlist;
    const bridge = { session: jest.fn() };
    let tokens: StalkerTokenCache;
    let send: jest.Mock;
    let client: StalkerAuthenticatedRequestClient;
    let handshake: jest.Mock;

    beforeEach(() => {
        Object.defineProperty(globalThis, 'stalkerAuthDiagnostics', {
            configurable: true,
            value: bridge,
        });
        tokens = new StalkerTokenCache();
        send = jest.fn();
        handshake = jest.fn();
        client = new StalkerAuthenticatedRequestClient(
            { sendIpcEvent: send } as unknown as DataService,
            tokens,
            async (row, options) => {
                if (!tokens.get(row._id)) {
                    handshake(options.diagnostic);
                    tokens.set(
                        row._id,
                        'new-token',
                        'fingerprint',
                        {
                            token: 'new-token',
                            diagnosticHandshake: {
                                operationId: options.diagnostic?.operationId,
                                completedAt: performance.now(),
                            },
                        },
                        'original-token'
                    );
                }
                return {
                    token: tokens.get(row._id),
                    diagnosticSession: tokens.diagnosticSession(row._id),
                };
            },
            jest.fn()
        );
        tokens.set(playlist._id, 'original-token', 'fingerprint');
    });

    afterEach(() => {
        Reflect.deleteProperty(globalThis, 'stalkerAuthDiagnostics');
        jest.clearAllMocks();
    });

    it('compares requests with the last dispatched watchdog generation', async () => {
        send.mockResolvedValueOnce('Authorization failed.').mockResolvedValue({
            js: {},
        });
        const watchdog = { type: 'watchdog', action: 'get_events' };
        await expect(
            client.request(playlist, watchdog, false)
        ).rejects.toMatchObject({ kind: 'auth-failed' });
        expect(handshake).not.toHaveBeenCalled();
        await client.request(playlist, { action: 'get_genres' });
        await client.request(playlist, watchdog, false);
        await client.request(playlist, { action: 'create_link' });
        const contexts = send.mock.calls.map(
            ([, payload]) => payload.diagnostic
        );
        expect(contexts).toEqual([
            expect.objectContaining({
                sessionGeneration: 1,
                authAttempt: 1,
                renewalAttempted: false,
            }),
            expect.objectContaining({
                sessionGeneration: 2,
                sameGenerationAsWatchdog: false,
            }),
            expect.objectContaining({
                sessionGeneration: 2,
                sameGenerationAsWatchdog: false,
            }),
            expect.objectContaining({
                sessionGeneration: 2,
                sameGenerationAsWatchdog: true,
            }),
        ]);
        expect(
            contexts.every(
                (ctx) => ctx.sourceTraceId === contexts[0].sourceTraceId
            )
        ).toBe(true);
        expect(bridge.session).toHaveBeenCalledWith(
            'session_auth_refusal',
            expect.objectContaining({
                operationId: contexts[0].operationId,
                sessionGeneration: 1,
                cachedSessionGeneration: 1,
                cachedTokenRetired: true,
            }),
            'get_events'
        );
        expect(bridge.session).toHaveBeenCalledWith(
            'session_renewed',
            expect.objectContaining({
                operationId: contexts[1].operationId,
                sessionGeneration: 2,
            })
        );
    });

    it('reports a late watchdog refusal without retiring the newer cached token', async () => {
        let refuse!: (message: string) => void;
        send.mockReturnValueOnce(
            new Promise<string>((resolve) => {
                refuse = resolve;
            })
        );
        const pending = client.request(
            playlist,
            { type: 'watchdog', action: 'get_events' },
            false
        );
        await Promise.resolve();
        expect(send).toHaveBeenCalledTimes(1);
        tokens.set(playlist._id, 'replacement-token', 'fingerprint');
        refuse('Authorization failed.');

        await expect(pending).rejects.toMatchObject({ kind: 'auth-failed' });
        expect(bridge.session).toHaveBeenCalledWith(
            'session_auth_refusal',
            expect.objectContaining({
                sessionGeneration: 1,
                cachedSessionGeneration: 2,
                cachedTokenRetired: false,
            }),
            'get_events'
        );
        expect(tokens.get(playlist._id)).toBe('replacement-token');
        expect(handshake).not.toHaveBeenCalled();
    });

    it('keeps the same operation ID on the ordinary request retry', async () => {
        send.mockRejectedValueOnce({ status: 403 }).mockResolvedValueOnce({
            js: {},
        });
        await client.request(playlist, { action: 'get_genres' });
        const [first, second] = send.mock.calls.map(
            ([, payload]) => payload.diagnostic
        );
        expect(first).toMatchObject({
            authAttempt: 1,
            sessionGeneration: 1,
            renewalAttempted: false,
        });
        expect(second).toMatchObject({
            operationId: first.operationId,
            authAttempt: 2,
            sessionGeneration: 2,
            renewalAttempted: true,
        });
        expect(handshake).toHaveBeenCalledWith(
            expect.objectContaining({
                operationId: first.operationId,
                authAttempt: 2,
            })
        );
    });
});
