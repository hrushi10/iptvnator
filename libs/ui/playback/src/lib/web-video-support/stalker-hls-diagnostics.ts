import type { ErrorData } from 'hls.js';
import { createHlsPlaybackEvidence } from '@iptvnator/playback/util';
import {
    getStalkerAuthDiagnostics,
    safeStalkerHlsDenyReason,
} from '@iptvnator/shared/interfaces';

/** Observes the first 403 HLS.js reports for this engine instance. */
export function observeStalkerHls403(sourceUrl: string) {
    const diagnostics = getStalkerAuthDiagnostics();
    if (!diagnostics) return undefined;

    const playbackId = crypto.randomUUID();
    diagnostics.playbackStarted(playbackId, sourceUrl);
    let reported = false;
    return (data: ErrorData) => {
        if (reported || data.response?.code !== 403) return;
        reported = true;
        const { stage } = createHlsPlaybackEvidence(data);
        diagnostics.hlsForbidden(
            playbackId,
            stage,
            readDenialReason(data.networkDetails)
        );
    };
}

function readDenialReason(networkDetails: unknown) {
    try {
        if (networkDetails instanceof XMLHttpRequest) {
            return safeStalkerHlsDenyReason(
                networkDetails.getResponseHeader('x-deny-reason')
            );
        }
        if (networkDetails instanceof Response) {
            return safeStalkerHlsDenyReason(
                networkDetails.headers.get('x-deny-reason')
            );
        }
    } catch {
        // The network object can disappear before its headers are accessible.
    }
    return 'unavailable';
}
