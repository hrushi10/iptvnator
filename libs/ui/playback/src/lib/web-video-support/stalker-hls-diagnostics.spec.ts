import { ErrorDetails, ErrorTypes, type ErrorData } from 'hls.js';
import { observeStalkerHls403 } from './stalker-hls-diagnostics';

describe('observeStalkerHls403', () => {
    const bridge = { playbackStarted: jest.fn(), hlsForbidden: jest.fn() };
    const media = 'https://media.example.test/live.m3u8?token=synthetic';

    afterEach(() => {
        Reflect.deleteProperty(globalThis, 'stalkerAuthDiagnostics');
        jest.clearAllMocks();
    });

    it('does not attach diagnostics without the Electron opt-in bridge', () => {
        expect(observeStalkerHls403(media)).toBeUndefined();
    });

    it.each([
        ['api_closed', 'api_closed'],
        ['api_closed: synthetic-sensitive-value', 'other'],
        [null, 'unavailable'],
    ])(
        'reports only the first HLS 403 with the sanitized header category',
        (header, expected) => {
            Object.defineProperty(globalThis, 'stalkerAuthDiagnostics', {
                configurable: true,
                value: bridge,
            });
            const request = new XMLHttpRequest();
            jest.spyOn(request, 'getResponseHeader').mockReturnValue(header);
            const observe = observeStalkerHls403(media);
            expect(observe).toBeDefined();
            const event = (code: number) =>
                ({
                    type: ErrorTypes.NETWORK_ERROR,
                    details: ErrorDetails.LEVEL_LOAD_ERROR,
                    fatal: false,
                    response: { code },
                    networkDetails: request,
                }) as ErrorData;
            observe?.(event(404));
            observe?.(event(403));
            observe?.(event(403));
            const [[id, url]] = bridge.playbackStarted.mock.calls;
            expect(url).toBe(media);
            expect(bridge.hlsForbidden.mock.calls).toEqual([
                [id, 'level', expected],
            ]);
            expect(request.getResponseHeader).toHaveBeenCalledWith(
                'x-deny-reason'
            );
        }
    );
});
