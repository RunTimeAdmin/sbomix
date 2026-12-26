'use strict';

// Any host under the same domain can set a cookie that the browser sends here
// too. With a __Host- name it can't: browsers only take that from this host
// itself, with Secure and Path=/. Development runs over plain http, without
// Secure, so the names have no prefix there.

const development = () => process.env.NODE_ENV === 'development';
const fullName    = (name) => (development() ? name : `__Host-${name}`);

function setCookie(name, value, maxAge, sameSite = 'Strict') {
    const secure = development() ? '' : ' Secure;';
    return `${fullName(name)}=${value}; HttpOnly;${secure} SameSite=${sameSite}; Max-Age=${maxAge}; Path=/`;
}

function readCookie(header, name) {
    const start = `${fullName(name)}=`;
    for (const part of (header || '').split(';')) {
        // Not trim(): that also drops characters a browser counts as part of the
        // name, and the browser has no rules for such a name.
        const pair = part.replace(/^[ \t]+/, '');
        if (pair.startsWith(start)) return pair.slice(start.length) || null;
    }
    return null;
}

module.exports = { setCookie, readCookie };
