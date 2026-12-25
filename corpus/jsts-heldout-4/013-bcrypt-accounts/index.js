'use strict';

const bcrypt = require('bcrypt');

async function register(password) {
  const saltRounds = 12;
  return bcrypt.hash(password, saltRounds);
}

async function login(password, stored) {
  return bcrypt.compare(password, stored);
}

function registerSync(password) {
  return bcrypt.hashSync(password, 10);
}

module.exports = { register, login, registerSync };
