'use strict';

// The dashboard's CSP has no 'unsafe-inline', and the report window inherits it,
// so nothing inline in the report runs there. printReport has to set the print
// button's handler from dashboard.js.

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const vm = require('node:vm');

const src = fs.readFileSync(path.join(__dirname, '../src/api/dashboard.js'), 'utf8');

test('the print button in the report window prints', () => {
    const fn = src.match(/function printReport\(\) \{[\s\S]*?\n\}/)[0];
    const button = {};
    let written = '', prints = 0;
    const win = {
        document: {
            write: (html) => { written = html; },
            close: () => {},
            querySelector: (sel) => (sel === '.print-btn' && written ? button : null),
        },
        addEventListener: () => {},
        print: () => { prints++; },
    };
    vm.runInNewContext(`${fn}\nprintReport();`, { buildReport: () => '<html>', window: { open: () => win } });

    assert.strictEqual(typeof button.onclick, 'function');
    button.onclick();
    assert.strictEqual(prints, 1);
});

test('a blocked pop-up gets a message instead of an error', () => {
    const fn = src.match(/function printReport\(\) \{[\s\S]*?\n\}/)[0];
    const alerts = [];
    vm.runInNewContext(`${fn}\nprintReport();`, { buildReport: () => '<html>', window: { open: () => null }, alert: (m) => alerts.push(m) });
    assert.strictEqual(alerts.length, 1);
    assert.match(alerts[0], /pop-ups/);
});
