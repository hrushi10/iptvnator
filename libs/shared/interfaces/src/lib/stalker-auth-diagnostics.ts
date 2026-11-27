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

const sessionEvents = [
    'session_created',
    'session_reused',
    'session_renewed',
    'session_auth_refusal',
    'portal_request_session_unavailable',
    'watchdog_ping_session_unavailable',
    'watchdog_tick',
    'watchdog_tick_skipped',
    'portal_repair_requested',
    'portal_repair_probe_started',
    'portal_repair_applied',
    'portal_repair_no_change',
] as const;

export type StalkerSessionDiagnosticEvent = (typeof sessionEvents)[number];
const sessionEventNames = new Set<string>(sessionEvents);

export function isStalkerSessionDiagnosticEvent(
    value: unknown
): value is StalkerSessionDiagnosticEvent {
    return typeof value === 'string' && sessionEventNames.has(value);
}

export interface StalkerDiagnosticContext {
    operationId?: string;
    sourceTraceId?: string;
    sessionGeneration?: number;
    authAttempt?: number;
    sinceHandshakeMs?: number;
    renewalAttempted?: boolean;
    sameGenerationAsWatchdog?: boolean;
    watchdogPhase?: 'init' | 'periodic';
    watchdogPeriodSeconds?: number;
    watchdogTimeslotSeconds?: number;
    cachedSessionGeneration?: number;
    cachedTokenRetired?: boolean;
    requestAfterRepair?: boolean;
    usedRepairOverride?: boolean;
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
        sourceTraceId: safeStalkerDiagnosticId(input['sourceTraceId']),
        sessionGeneration: diagnosticInteger(input['sessionGeneration'], 1),
        authAttempt: diagnosticInteger(input['authAttempt'], 1, 2),
        sinceHandshakeMs: diagnosticInteger(input['sinceHandshakeMs']),
        renewalAttempted: diagnosticBoolean(input['renewalAttempted']),
        sameGenerationAsWatchdog: diagnosticBoolean(
            input['sameGenerationAsWatchdog']
        ),
        watchdogPhase:
            input['watchdogPhase'] === 'init' ||
            input['watchdogPhase'] === 'periodic'
                ? input['watchdogPhase']
                : undefined,
        watchdogPeriodSeconds: diagnosticInteger(
            input['watchdogPeriodSeconds'],
            30,
            3600
        ),
        watchdogTimeslotSeconds: diagnosticInteger(
            input['watchdogTimeslotSeconds'],
            0,
            3599
        ),
        cachedSessionGeneration: diagnosticInteger(
            input['cachedSessionGeneration'],
            1
        ),
        cachedTokenRetired: diagnosticBoolean(input['cachedTokenRetired']),
        requestAfterRepair: diagnosticBoolean(input['requestAfterRepair']),
        usedRepairOverride: diagnosticBoolean(input['usedRepairOverride']),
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
