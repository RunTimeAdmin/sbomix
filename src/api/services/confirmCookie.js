'use strict';

// Emailed links open a confirm page, and only the button on it acts. The page
// sets a SameSite=Strict cookie and repeats its value in the form. A form
// posted from another site does not carry that cookie, so it is refused.

const crypto = require('crypto');
const { readCookie } = require('./cookies');

function confirmMatches(req, name) {
    const confirm = req.body?.confirm;
    const cookie  = readCookie(req.headers.cookie, name);
    if (typeof confirm !== 'string' || !cookie) return false;
    const a = Buffer.from(confirm);
    const b = Buffer.from(cookie);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
}

module.exports = { confirmMatches };
