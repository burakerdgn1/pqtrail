const bcrypt = require('bcrypt');

const ROUNDS = 12;

async function register(password) {
  const salt = await bcrypt.genSalt(ROUNDS);
  return bcrypt.hash(password, salt);
}

async function login(password, stored) {
  return bcrypt.compare(password, stored);
}

module.exports = { register, login };
