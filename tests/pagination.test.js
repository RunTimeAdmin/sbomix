'use strict';

const { test } = require('node:test');
const assert = require('node:assert');
const { parsePage, pageOf } = require('../src/api/pagination');

test('parsePage defaults to the first 1000 rows', () => {
    assert.deepStrictEqual(parsePage({}), { limit: 1000, offset: 0 });
    assert.deepStrictEqual(parsePage({ limit: '50', offset: '100' }), { limit: 50, offset: 100 });
});

test('parsePage refuses values out of range, fractions, text and repeated params', () => {
    for (const q of [
        { limit: '0' }, { limit: '1001' }, { limit: '2.5' }, { limit: 'abc' }, { limit: '' },
        { offset: '-1' }, { offset: '1e10' }, { offset: 'x' }, { limit: ['10', '20'] },
    ]) {
        assert.strictEqual(parsePage(q), null, JSON.stringify(q));
    }
});

test('pageOf drops the look-ahead row and says where the next page starts', () => {
    assert.deepStrictEqual(pageOf([1, 2, 3], { limit: 2, offset: 4 }), { rows: [1, 2], next_offset: 6 });
    assert.deepStrictEqual(pageOf([1, 2], { limit: 2, offset: 4 }), { rows: [1, 2], next_offset: null });
});
