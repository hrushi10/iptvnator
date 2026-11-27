import type { StalkerRequestOptions } from './stalker-request-options';
import {
    extractStalkerAuthFailureBody,
    getStalkerAuthDiagnostics,
    isFullStalkerPortalPlaylist,
    type Playlist,
    STALKER_REQUEST,
    type StalkerDiagnosticContext,
} from '@iptvnator/shared/interfaces';
import type { DataService } from '@iptvnator/services';
import { StalkerPortalError } from './stalker-portal-error';
import { createStalkerRequestDiagnostic } from './stalker-diagnostic-context';
import { isStalkerAuthorizationFailure } from './stalker-response-classification';
import { stalkerSessionFingerprint } from './stalker-session-store';
import type {
    StalkerTokenCache,
    StalkerTokenResult,
} from './stalker-token-cache';

interface RequestAttempt extends StalkerDiagnosticContext {
    authAttempt: 1 | 2;
    renewalAttempted: boolean;
}

/** Authenticated request + one-shot session renewal shared by all callers. */
export class StalkerAuthenticatedRequestClient {
    constructor(
        private readonly dataService: DataService,
        private readonly tokens: StalkerTokenCache,
        private readonly ensureToken: (
            playlist: Playlist,
            options: StalkerRequestOptions
        ) => Promise<StalkerTokenResult>,
        private readonly assertCurrent: (
            playlist: Playlist,
            sessionFingerprint: string
        ) => void
    ) {}

    async request<T>(
        playlist: Playlist,
        params: Record<string, string | number>,
        retryOnAuthFailure = true,
        options: StalkerRequestOptions = {},
        previousAttempt?: RequestAttempt
    ): Promise<T> {
        // Bind the whole request to one immutable connection snapshot. An
        // Edit can replace the authoritative endpoint/mode while transport is
        // in flight; its old response must never reach a store or player.
        const configuration = { ...playlist } as Playlist;
        const sessionFingerprint = stalkerSessionFingerprint(configuration);
        const bridge = getStalkerAuthDiagnostics();
        const trace =
            options.diagnostic ??
            (previousAttempt
                ? undefined
                : createStalkerRequestDiagnostic(configuration._id));
        const attempt: RequestAttempt | undefined =
            previousAttempt ??
            (trace && { ...trace, authAttempt: 1, renewalAttempted: false });
        const watchdog =
            params.action === 'get_events' && params.type === 'watchdog';
        let session: StalkerTokenResult;
        try {
            session = await this.ensureToken(
                configuration,
                attempt ? { ...options, diagnostic: attempt } : options
            );
        } catch (error) {
            if (attempt) {
                bridge?.session(
                    watchdog
                        ? 'watchdog_ping_session_unavailable'
                        : 'portal_request_session_unavailable',
                    attempt,
                    params.action
                );
            }
            throw error;
        }

        const { token, serialNumber } = session;
        const diagnostic = attempt && {
            ...attempt,
            ...this.tokens.requestDiagnostic(
                configuration._id,
                session.diagnosticSession,
                watchdog
            ),
        };
        const retryAttempt = attempt && {
            ...attempt,
            authAttempt: 2 as const,
            renewalAttempted: true,
        };

        const retireFailed = () => {
            const cachedSessionGeneration = diagnostic
                ? this.tokens.diagnosticSession(configuration._id)?.generation
                : undefined;
            const cachedTokenRetired = this.tokens.retireFailed(
                configuration._id,
                token
            );
            if (diagnostic) {
                bridge?.session(
                    'session_auth_refusal',
                    {
                        ...diagnostic,
                        cachedSessionGeneration,
                        cachedTokenRetired,
                    },
                    params.action
                );
            }
        };

        try {
            const response = await this.dataService.sendIpcEvent<T>(
                STALKER_REQUEST,
                {
                    url: configuration.portalUrl,
                    macAddress: configuration.macAddress,
                    params,
                    ...(options.silent ? { silent: true } : {}),
                    token,
                    ...(diagnostic ? { diagnostic } : {}),
                    ...(serialNumber ? { serialNumber } : {}),
                }
            );
            this.assertCurrent(configuration, sessionFingerprint);
            if (isStalkerAuthorizationFailure(response)) {
                return this.handleAuthorizationFailure<T>(
                    configuration,
                    params,
                    retireFailed,
                    response,
                    retryOnAuthFailure,
                    options,
                    retryAttempt
                );
            }
            return response;
        } catch (error) {
            // A classified response above is already wrapped with its
            // redacted portal body. Re-classifying that app-owned error would
            // discard the body and replace it with an empty failure.
            if (error instanceof StalkerPortalError) {
                throw error;
            }
            if (isStalkerAuthorizationFailure(error)) {
                retireFailed();
                if (
                    retryOnAuthFailure &&
                    isFullStalkerPortalPlaylist(configuration)
                ) {
                    return this.request<T>(
                        configuration,
                        params,
                        false,
                        options,
                        retryAttempt
                    );
                }
            }
            // Transport evidence (especially HTTP 401/403) is consumed by
            // lazy repair. Preserve it exactly after retry exhaustion.
            throw error;
        }
    }

    private handleAuthorizationFailure<T>(
        playlist: Playlist,
        params: Record<string, string | number>,
        retireFailed: () => void,
        failure: unknown,
        retryOnAuthFailure: boolean,
        options: StalkerRequestOptions,
        retryAttempt?: RequestAttempt
    ): Promise<T> {
        retireFailed();
        if (retryOnAuthFailure && isFullStalkerPortalPlaylist(playlist)) {
            return this.request<T>(
                playlist,
                params,
                false,
                options,
                retryAttempt
            );
        }

        const failureBody = extractStalkerAuthFailureBody(failure) ?? undefined;
        throw new StalkerPortalError('auth-failed', failureBody, failureBody);
    }
}
