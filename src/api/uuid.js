'use strict';

// IDs are Postgres UUIDs. A value that is not one makes Postgres throw (22P02),
// which would surface as a 500, so routes check the shape first.
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const isUuid = (v) => typeof v === 'string' && UUID_RE.test(v);

module.exports = { isUuid };
