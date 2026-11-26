import type { StalkerRequestOptions } from './stalker-request-options';
import {
    extractStalkerAuthFailureBody,
    getStalkerAuthDiagnostics,
    isFullStalkerPortalPlaylist,
    type Playlist,
    STALKER_REQUEST,
} from '@iptvnator/shared/interfaces';
import type { DataService } from '@iptvnator/services';
import { StalkerPortalError } from './stalker-portal-error';
import { isStalkerAuthorizationFailure } from './stalker-response-classification';
import { stalkerSessionFingerprint } from './stalker-session-store';
import type {
    StalkerTokenCache,
    StalkerTokenResult,
} from './stalker-token-cache';

interface RequestAttempt {
    operationId: string;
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
        const attempt =
            previousAttempt ??
            (bridge
                ? ({
                      operationId: crypto.randomUUID(),
                      authAttempt: 1,
                      renewalAttempted: false,
                  } as const)
                : undefined);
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
                    token,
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
                this.tokens.retireFailed(configuration._id, token);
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
        failedToken: string | null,
        failure: unknown,
        retryOnAuthFailure: boolean,
        options: StalkerRequestOptions,
        retryAttempt?: RequestAttempt
    ): Promise<T> {
        this.tokens.retireFailed(playlist._id, failedToken);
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
