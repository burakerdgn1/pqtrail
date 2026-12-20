const jwt = require('jsonwebtoken');
const plugins = require('company-plugins');

const options = { algorithm: 'HS256' };
plugins.decorate(options);

exports.issue = (claims, secret) => jwt.sign(claims, secret, options);
