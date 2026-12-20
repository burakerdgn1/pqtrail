const bcrypt = require('bcrypt');

async function register(password) {
  const hash = await bcrypt.hash(password, 12);
  return hash;
}

async function login(password, stored) {
  return bcrypt.compare(password, stored);
}

module.exports = { register, login };
