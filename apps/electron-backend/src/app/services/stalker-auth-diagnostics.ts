import { randomUUID } from 'node:crypto';
import { ipcMain } from 'electron';
import {
    isStalkerAuthFailureResponse,
    isStalkerSessionDiagnosticEvent,
    resolveStalkerPlaybackUrl,
    safeStalkerDiagnosticContext,
    safeStalkerDiagnosticId,
    safeStalkerDiagnosticOperation,
    safeStalkerHlsDenyReason,
    STALKER_AUTH_DIAGNOSTICS_CHANNEL,
    type StalkerDiagnosticContext,
} from '@iptvnator/shared/interfaces';

type Outcome =
    | 'success'
    | 'auth-failed'
    | 'rejected'
    | 'http-error'
    | 'transport-error'
    | 'cancelled';

const hlsStages = new Set([
    'manifest',
    'level',
    'segment',
    'key',
    'audio-track',
    'subtitle-track',
    'media',
    'unknown',
]);
const linkMatchWindowMs = 10 * 60 * 1000;
const maxEntries = 128;

interface LinkDiagnostic extends StalkerDiagnosticContext {
    issuedAt: number;
}
interface PlaybackDiagnostic {
    startedAt: number;
    link?: LinkDiagnostic;
}

// Private lookup only, behind the diagnostic flag. The exact URL distinguishes
// different links on the same path. Neither it nor a derivative enters a log.
const links = new Map<string, LinkDiagnostic>();
const playbacks = new Map<string, PlaybackDiagnostic>();
const lastWatchdogs = new Map<
    string,
    { startedAt: number; operationId: string; sessionGeneration?: number }
>();

export function stalkerAuthDiagnosticsEnabled(): boolean {
    return process.env.IPTVNATOR_STALKER_AUTH_DIAG === '1';
}

function write(event: string, fields: object) {
    console.log(
        `[IPTV-AUTH-DIAG] ${event} ${JSON.stringify({
            timestamp: new Date().toISOString(),
            elapsedMs: Math.round(performance.now()),
            event,
            ...fields,
        })}`
    );
}

function putBounded<T>(map: Map<string, T>, key: string, value: T) {
    map.delete(key);
    map.set(key, value);
    if (map.size > maxEntries) {
        const oldest = map.keys().next();
        if (!oldest.done) map.delete(oldest.value);
    }
}

function linkKey(senderId: number, sourceUrl: unknown): string | undefined {
    if (typeof sourceUrl !== 'string' || sourceUrl.length > 16_384) return;
    try {
        const url = new URL(sourceUrl);
        if (url.protocol !== 'http:' && url.protocol !== 'https:') return;
        url.hash = '';
        return `${senderId}:${url.href}`;
    } catch {
        return;
    }
}

function rememberLink(
    senderId: number,
    url: string,
    context: StalkerDiagnosticContext
) {
    const now = performance.now();
    for (const [key, link] of links) {
        if (now - link.issuedAt > linkMatchWindowMs) links.delete(key);
    }
    const key = linkKey(senderId, url);
    if (key) putBounded(links, key, { ...context, issuedAt: now });
}

export function registerStalkerAuthDiagnosticEvents() {
    if (!stalkerAuthDiagnosticsEnabled()) return;

    ipcMain.on(
        STALKER_AUTH_DIAGNOSTICS_CHANNEL,
        ({ sender }, kind: unknown, id: unknown, a: unknown, b: unknown) => {
            if (kind === 'session' && isStalkerSessionDiagnosticEvent(id)) {
                const context = safeStalkerDiagnosticContext(a);
                write(id, {
                    ...context,
                    operation: safeStalkerDiagnosticOperation(b),
                });
                return;
            }
            const playbackId = safeStalkerDiagnosticId(id);
            if (!playbackId) return;
            const key = `${sender.id}:${playbackId}`;
            if (kind === 'playback-started') {
                const urlKey = linkKey(sender.id, a);
                const now = performance.now();
                const link = urlKey ? links.get(urlKey) : undefined;
                putBounded(playbacks, key, {
                    startedAt: now,
                    link:
                        link && now - link.issuedAt <= linkMatchWindowMs
                            ? link
                            : undefined,
                });
            } else if (kind === 'hls-forbidden') {
                const playback = playbacks.get(key);
                if (!playback) return;
                playbacks.delete(key);
                const { link } = playback;
                const now = performance.now();
                const watchdog = link?.sourceTraceId
                    ? lastWatchdogs.get(`${sender.id}:${link.sourceTraceId}`)
                    : undefined;
                write('hls_first_403', {
                    playbackId,
                    ...safeStalkerDiagnosticContext(link),
                    sinceHandshakeMs:
                        link?.sinceHandshakeMs === undefined
                            ? undefined
                            : link.sinceHandshakeMs +
                              Math.round(now - link.issuedAt),
                    operation: link ? 'create_link' : undefined,
                    linked: Boolean(link),
                    stage:
                        typeof a === 'string' && hlsStages.has(a)
                            ? a
                            : 'unknown',
                    httpStatus: 403,
                    lastWatchdogOperationId: watchdog?.operationId,
                    lastWatchdogSessionGeneration: watchdog?.sessionGeneration,
                    sinceWatchdogStartMs: watchdog
                        ? Math.round(now - watchdog.startedAt)
                        : undefined,
                    denialReason:
                        b === 'unavailable' ? b : safeStalkerHlsDenyReason(b),
                    sincePlaybackStartMs: Math.round(now - playback.startedAt),
                    sincePlaybackLinkMs: link
                        ? Math.round(now - link.issuedAt)
                        : undefined,
                });
            }
        }
    );
}

export function beginStalkerRequestDiagnostic(
    senderId: number,
    payload: {
        url: string;
        params: Record<string, string | number>;
        diagnostic?: StalkerDiagnosticContext;
    }
) {
    if (!stalkerAuthDiagnosticsEnabled()) return undefined;
    const operation = safeStalkerDiagnosticOperation(payload.params?.action);
    const context = safeStalkerDiagnosticContext(payload.diagnostic);
    context.operationId ??= randomUUID();
    const fields = { ...context, operation };
    const startedAt = performance.now();
    const scope =
        operation === 'handshake'
            ? 'handshake'
            : operation === 'get_events'
              ? 'watchdog_ping'
              : operation === 'create_link'
                ? 'playback_link'
                : 'portal_request';
    if (
        scope === 'watchdog_ping' &&
        payload.params.type === 'watchdog' &&
        context.sourceTraceId
    ) {
        putBounded(lastWatchdogs, `${senderId}:${context.sourceTraceId}`, {
            startedAt,
            operationId: context.operationId,
            sessionGeneration: context.sessionGeneration,
        });
    }
    write(
        scope === 'playback_link'
            ? 'playback_link_requested'
            : `${scope}_start`,
        fields
    );

    const finish = (outcome: Outcome, httpStatus?: number, url?: string) => {
        const durationMs = Math.round(performance.now() - startedAt);
        const sinceHandshakeMs =
            context.sinceHandshakeMs === undefined
                ? undefined
                : context.sinceHandshakeMs + durationMs;
        if (url) rememberLink(senderId, url, { ...context, sinceHandshakeMs });
        const event =
            outcome === 'success'
                ? scope === 'playback_link'
                    ? 'playback_link_issued'
                    : `${scope}_success`
                : scope === 'handshake'
                  ? 'handshake_failure'
                  : scope === 'playback_link'
                    ? 'playback_link_failed'
                    : outcome === 'auth-failed'
                      ? `${scope}_auth_failed`
                      : `${scope}_failed`;
        write(event, {
            ...fields,
            sinceHandshakeMs,
            outcome,
            httpStatus:
                typeof httpStatus === 'number' &&
                Number.isInteger(httpStatus) &&
                httpStatus >= 100 &&
                httpStatus <= 599
                    ? httpStatus
                    : undefined,
            durationMs,
        });
    };

    return {
        response(status: number, data: unknown) {
            if (isStalkerAuthFailureResponse(data)) {
                finish('auth-failed', status);
                return;
            }
            const js = (
                data as {
                    js?: { cmd?: unknown; token?: unknown; error?: unknown };
                } | null
            )?.js;
            if (scope === 'playback_link') {
                const originalCmd = payload.params.cmd;
                const url =
                    !js?.error && typeof js?.cmd === 'string'
                        ? resolveStalkerPlaybackUrl(
                              payload.url,
                              typeof originalCmd === 'string'
                                  ? originalCmd
                                  : '',
                              js.cmd
                          )
                        : '';
                if (linkKey(senderId, url)) {
                    finish('success', status, url);
                } else {
                    finish('rejected', status);
                }
                return;
            }
            finish(
                scope === 'handshake' && !js?.token ? 'rejected' : 'success',
                status
            );
        },
        error(status: number | undefined, cancelled: boolean) {
            finish(
                cancelled
                    ? 'cancelled'
                    : status === 401 || status === 403
                      ? 'auth-failed'
                      : status
                        ? 'http-error'
                        : 'transport-error',
                status
            );
        },
    };
}
