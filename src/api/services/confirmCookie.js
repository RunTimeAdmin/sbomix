'use strict';

// Emailed links open a confirm page, and only the button on it acts. The page
// sets a SameSite=Strict cookie and repeats its value in the form. A form
// posted from another site does not carry that cookie, so it is refused.

const crypto = require('crypto');
const { parseCookie } = require('./sessionService');

// name doubles as the cookie name; path limits it to the confirming route.
function confirmCookie(name, path, value, maxAge) {
    const secure = process.env.NODE_ENV !== 'development' ? '; Secure' : '';
    return `${name}=${value}; HttpOnly; SameSite=Strict; Path=${path}; Max-Age=${maxAge}${secure}`;
}

function confirmMatches(req, name) {
    const confirm = req.body?.confirm;
    const cookie  = parseCookie(req.headers.cookie, name);
    if (typeof confirm !== 'string' || !cookie) return false;
    const a = Buffer.from(confirm);
    const b = Buffer.from(cookie);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
}

module.exports = { confirmCookie, confirmMatches };
