import {
    getStalkerAuthDiagnostics,
    type StalkerDiagnosticContext,
} from '@iptvnator/shared/interfaces';
import type { StalkerAuthenticationResult } from './stalker-auth.types';
import { stalkerDiagnosticSourceId } from './stalker-diagnostic-context';

interface DiagnosticSession {
    generation: number;
    handshakeAt?: number;
}

export interface StalkerTokenResult {
    token: string | null;
    serialNumber?: string;
    diagnosticSession?: DiagnosticSession;
}

export interface StalkerPendingAuth {
    promise: Promise<StalkerTokenResult & { token: string }>;
    identityFingerprint: string;
}

/**
 * In-memory session state for the current app run, keyed by playlist ID and
 * tagged with the identity fingerprint the session was negotiated for.
 *
 * The tagging is the point: a playlist whose endpoint, identity or login was
 * edited must never inherit the previous session — neither the cached token
 * nor an authentication still in flight for the old one. The key comes from
 * `stalkerSessionFingerprint`, so an edit applies without a restart.
 */
export class StalkerTokenCache {
    private readonly tokens = new Map<
        string,
        {
            token: string;
            identityFingerprint: string;
            diagnostic?: DiagnosticSession;
        }
    >();
    private generation = 0;
    private readonly lastWatchdogGeneration = new Map<string, number>();
    private readonly pending = new Map<string, StalkerPendingAuth>();

    /**
     * The cached token regardless of identity. Playback fast paths that
     * cannot supply an identity use this; `takeFor` is the checked accessor.
     */
    get(playlistId: string): string | null {
        return this.tokens.get(playlistId)?.token || null;
    }

    set(
        playlistId: string,
        token: string,
        sessionFingerprint: string,
        authentication?: StalkerAuthenticationResult,
        previousToken?: string
    ): void {
        const bridge = getStalkerAuthDiagnostics();
        const handshake = authentication?.diagnosticHandshake;
        const diagnostic = bridge
            ? {
                  generation: ++this.generation,
                  handshakeAt: handshake?.completedAt,
              }
            : undefined;
        const previous = previousToken ?? this.get(playlistId);
        this.tokens.set(playlistId, {
            token,
            identityFingerprint: sessionFingerprint,
            diagnostic,
        });

        if (diagnostic) {
            const event =
                previous === token
                    ? 'session_reused'
                    : previous
                      ? 'session_renewed'
                      : 'session_created';
            bridge?.session(event, {
                operationId: handshake?.operationId,
                sourceTraceId: stalkerDiagnosticSourceId(playlistId),
                sessionGeneration: diagnostic.generation,
                sinceHandshakeMs:
                    diagnostic.handshakeAt === undefined
                        ? undefined
                        : Math.round(
                              performance.now() - diagnostic.handshakeAt
                          ),
            });
        }
    }

    diagnosticSession(playlistId: string) {
        return this.tokens.get(playlistId)?.diagnostic;
    }

    result(playlistId: string, token: string, serialNumber?: string) {
        const diagnosticSession = this.diagnosticSession(playlistId);
        return {
            token,
            serialNumber,
            ...(diagnosticSession ? { diagnosticSession } : {}),
        };
    }

    requestDiagnostic(
        playlistId: string,
        session: DiagnosticSession | undefined,
        watchdog: boolean
    ): StalkerDiagnosticContext {
        if (!session) return {};
        const lastWatchdog = this.lastWatchdogGeneration.get(playlistId);
        if (watchdog)
            this.lastWatchdogGeneration.set(playlistId, session.generation);
        return {
            sessionGeneration: session.generation,
            sinceHandshakeMs:
                session.handshakeAt === undefined
                    ? undefined
                    : Math.round(performance.now() - session.handshakeAt),
            sameGenerationAsWatchdog:
                lastWatchdog === undefined
                    ? undefined
                    : session.generation === lastWatchdog,
        };
    }

    clear(playlistId: string): void {
        this.tokens.delete(playlistId);
    }

    /**
     * The cached token when it was negotiated for this exact identity. A
     * mismatch retires the entry and returns null, so the caller
     * authenticates as the current identity instead of pairing a new one
     * with an old session.
     */
    takeFor(playlistId: string, fingerprint: string): string | null {
        const cached = this.tokens.get(playlistId);
        if (!cached) {
            return null;
        }
        if (cached.identityFingerprint === fingerprint) {
            return cached.token;
        }

        this.clear(playlistId);
        return null;
    }

    /**
     * Clears the cached token only while it is still the one that just
     * failed. A request dispatched with the previous token can see its
     * authorization failure arrive after a profile refresh has already
     * cached a fresh token — deleting blindly would kill that fresh token
     * and trigger a cascade of competing handshakes on strict portals.
     */
    retireFailed(playlistId: string, failedToken: string | null): boolean {
        if (!failedToken || this.get(playlistId) !== failedToken) return false;

        this.clear(playlistId);
        return true;
    }

    getPending(playlistId: string): StalkerPendingAuth | undefined {
        return this.pending.get(playlistId);
    }

    setPending(playlistId: string, entry: StalkerPendingAuth): void {
        this.pending.set(playlistId, entry);
    }

    clearPending(playlistId: string): void {
        this.pending.delete(playlistId);
    }

    /** Retires the pending slot only when it is still the caller's own. */
    clearPendingIf(playlistId: string, entry: StalkerPendingAuth): void {
        if (this.pending.get(playlistId) === entry) {
            this.pending.delete(playlistId);
        }
    }
}
