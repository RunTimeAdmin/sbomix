'use strict';

// List endpoints return at most MAX_PAGE rows. ?limit= (1 to 1000, default
// 1000) and ?offset= pick the page; next_offset says where the next one starts.
const MAX_PAGE = 1000;

// Returns { limit, offset }, or null when either is not a whole number in range.
function parsePage(query) {
    const limit  = query.limit  === undefined ? MAX_PAGE : Number(query.limit);
    const offset = query.offset === undefined ? 0        : Number(query.offset);
    if (!Number.isInteger(limit)  || limit < 1 || limit > MAX_PAGE) return null;
    if (!Number.isInteger(offset) || offset < 0 || offset > 1e9)     return null;
    return { limit, offset };
}

// Repositories fetch limit + 1 rows; the extra row only shows there is more.
function pageOf(rows, { limit, offset }) {
    const more = rows.length > limit;
    return { rows: more ? rows.slice(0, limit) : rows, next_offset: more ? offset + limit : null };
}

const PAGE_ERROR = { error: `limit must be 1 to ${MAX_PAGE} and offset a whole number of 0 or more` };

module.exports = { MAX_PAGE, parsePage, pageOf, PAGE_ERROR };
