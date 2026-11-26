export {
    hasHttpScheme,
    isPlayableHttpUrl,
    normalizeStalkerPlaybackCommand,
    resolveStalkerPlaybackUrl,
} from '@iptvnator/shared/interfaces';

export function shouldResolveMovieFileId(
    item: { has_files?: unknown } | null | undefined,
    cmd: string
): boolean {
    return (
        item?.has_files !== undefined &&
        !cmd.includes('://') &&
        cmd.includes('/media/') &&
        !cmd.includes('/media/file_')
    );
}
