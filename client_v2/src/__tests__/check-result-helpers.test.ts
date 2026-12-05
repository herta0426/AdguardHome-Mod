import { describe, expect, it } from 'vitest';

import intl from 'panel/common/intl';
import { FILTERED_STATUS, SPECIAL_FILTER_ID } from 'panel/helpers/constants';

import { getCheckResultMeta } from '../components/UserRules/checkResultHelpers';

describe('getCheckResultMeta', () => {
    const filters = [
        {
            id: 101,
            name: 'Example Blocklist',
            url: 'https://filters.example/blocklist.txt',
            enabled: true,
            lastUpdated: '',
            rulesCount: 12,
        },
    ];
    const whitelistFilters = [
        {
            id: 201,
            name: 'Example Allowlist',
            url: 'https://filters.example/allowlist.txt',
            enabled: true,
            lastUpdated: '',
            rulesCount: 7,
        },
    ];

    it('localizes filter and allowlist reasons through translation keys', () => {
        const blockedMeta = getCheckResultMeta({
            reason: FILTERED_STATUS.FILTERED_BLACK_LIST,
            rules: [{ filter_list_id: 101, text: '||filtered.example^' }],
            filters,
            whitelistFilters: [],
        });

        const allowedMeta = getCheckResultMeta({
            reason: FILTERED_STATUS.NOT_FILTERED_WHITE_LIST,
            rules: [{ filter_list_id: 201, text: '@@||allowed.example^$important' }],
            filters: [],
            whitelistFilters,
        });

        expect(blockedMeta.reason).toBeUndefined();
        expect(blockedMeta.source).toBe('Example Blocklist');
        expect(blockedMeta.sourceListType).toBe('blocklist');
        expect(allowedMeta.reason).toBeUndefined();
        expect(allowedMeta.source).toBe('Example Allowlist');
        expect(allowedMeta.sourceListType).toBe('allowlist');
        expect(allowedMeta.actions).toEqual([
            {
                kind: 'disable-filter',
                label: intl.getMessage('user_rules_disable_filter'),
            },
        ]);
    });

    it('localizes custom filtering reasons through translation keys', () => {
        const customMeta = getCheckResultMeta({
            reason: FILTERED_STATUS.FILTERED_BLACK_LIST,
            rules: [
                {
                    filter_list_id: SPECIAL_FILTER_ID.CUSTOM_FILTERING_RULES,
                    text: '||blocked.example^',
                },
            ],
            filters: [],
            whitelistFilters: [],
        });

        expect(customMeta.reason).toBe(
            intl.getMessage('user_rules_reason_blocked_by', {
                source: intl.getMessage('custom_filtering_rules'),
            }),
        );
    });

    it('keeps custom allowlist actions limited to block', () => {
        const customAllowedMeta = getCheckResultMeta({
            reason: FILTERED_STATUS.NOT_FILTERED_WHITE_LIST,
            rules: [
                {
                    filter_list_id: SPECIAL_FILTER_ID.CUSTOM_FILTERING_RULES,
                    text: '@@||allowed.example^$important',
                },
            ],
            filters: [],
            whitelistFilters: [],
        });

        expect(customAllowedMeta.actions).toEqual([
            {
                kind: 'block',
                label: intl.getMessage('block'),
            },
        ]);
    });
});
