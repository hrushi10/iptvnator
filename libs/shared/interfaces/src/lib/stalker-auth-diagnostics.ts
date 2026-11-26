import { StalkerPortalActions } from './stalker-portal-actions.enum';

export const STALKER_AUTH_DIAGNOSTICS_CHANNEL = 'STALKER:AUTH_DIAGNOSTICS';

const operations = new Set<string>([
    ...Object.values(StalkerPortalActions),
    'get_profile',
    'get_events',
    'get_localization',
    'get_main_info',
    'get_account_info',
    'get_itv_subscription',
    'get_vod_info',
    'get_series_info',
    'get_link',
    'get_channels',
]);

export type StalkerSessionDiagnosticEvent =
    | 'session_created'
    | 'session_reused'
    | 'session_renewed'
    | 'portal_request_session_unavailable'
    | 'watchdog_ping_session_unavailable';

export interface StalkerDiagnosticContext {
    operationId?: string;
    sessionGeneration?: number;
    authAttempt?: number;
    sinceHandshakeMs?: number;
    renewalAttempted?: boolean;
    sameGenerationAsWatchdog?: boolean;
}

export interface StalkerAuthDiagnosticBridge {
    session: (
        event: StalkerSessionDiagnosticEvent,
        context: StalkerDiagnosticContext,
        operation?: string | number
    ) => void;
    playbackStarted: (playbackId: string, sourceUrl: string) => void;
    hlsForbidden: (
        playbackId: string,
        stage: string,
        reason: StalkerHlsDenyReason
    ) => void;
}

export type StalkerHlsDenyReason = 'api_closed' | 'other' | 'unavailable';

export function getStalkerAuthDiagnostics():
    StalkerAuthDiagnosticBridge | undefined {
    return (
        globalThis as { stalkerAuthDiagnostics?: StalkerAuthDiagnosticBridge }
    ).stalkerAuthDiagnostics;
}

export function safeStalkerDiagnosticOperation(value: unknown): string {
    return typeof value === 'string' && operations.has(value) ? value : 'other';
}

export function safeStalkerDiagnosticId(value: unknown): string | undefined {
    return typeof value === 'string' &&
        /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(
            value
        )
        ? value
        : undefined;
}

export function safeStalkerHlsDenyReason(value: unknown): StalkerHlsDenyReason {
    if (value === 'api_closed' || value === 'other') return value;
    return value === undefined || value === null || value === ''
        ? 'unavailable'
        : 'other';
}

/** Build a new record. Never pass request parameters, bodies, headers or errors to the sink. */
export function safeStalkerDiagnosticContext(
    value: unknown
): StalkerDiagnosticContext {
    if (!value || typeof value !== 'object') return {};
    const input = value as Record<string, unknown>;
    return {
        operationId: safeStalkerDiagnosticId(input['operationId']),
        sessionGeneration: diagnosticInteger(input['sessionGeneration'], 1),
        authAttempt: diagnosticInteger(input['authAttempt'], 1, 2),
        sinceHandshakeMs: diagnosticInteger(input['sinceHandshakeMs']),
        renewalAttempted: diagnosticBoolean(input['renewalAttempted']),
        sameGenerationAsWatchdog: diagnosticBoolean(
            input['sameGenerationAsWatchdog']
        ),
    };
}

function diagnosticInteger(
    value: unknown,
    min = 0,
    max = Number.MAX_SAFE_INTEGER
) {
    return typeof value === 'number' &&
        Number.isSafeInteger(value) &&
        value >= min &&
        value <= max
        ? value
        : undefined;
}

function diagnosticBoolean(value: unknown) {
    return typeof value === 'boolean' ? value : undefined;
}
