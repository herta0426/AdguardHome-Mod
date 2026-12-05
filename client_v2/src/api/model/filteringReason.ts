/**
 * Request filtering status.
 */
export type FilteringReason =
    | 'NotFilteredNotFound'
    | 'NotFilteredWhiteList'
    | 'NotFilteredError'
    | 'FilteredBlackList'
    | 'FilteredInvalid'
    | 'Rewrite'
    | 'RewriteEtcHosts'
    | 'RewriteRule'
    | 'FilteredSNI'
    | 'NotFilteredSNI';
