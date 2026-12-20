const { hashSync } = require('bcryptjs');

module.exports = ['alice', 'bob'].map((user) => ({ user, password: hashSync(`${user}-dev-only`, 4) }));
