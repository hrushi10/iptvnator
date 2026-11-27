import { getStalkerAuthDiagnostics } from '@iptvnator/shared/interfaces';

const sourceIds = new Map<string, string>();

/** Local correlation only. The playlist ID never crosses the diagnostic bridge. */
export function stalkerDiagnosticSourceId(playlistId: string): string {
    const existing = sourceIds.get(playlistId);
    if (existing) return existing;

    const id = crypto.randomUUID();
    sourceIds.set(playlistId, id);
    return id;
}

export function createStalkerRequestDiagnostic(playlistId: string) {
    if (!getStalkerAuthDiagnostics()) return undefined;

    return {
        operationId: crypto.randomUUID(),
        sourceTraceId: stalkerDiagnosticSourceId(playlistId),
    };
}
