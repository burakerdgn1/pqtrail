const bcrypt = require('bcrypt');

async function register(password) {
  const salt = await bcrypt.genSalt(12);
  return bcrypt.hash(password, salt);
}

async function login(password, stored) {
  return bcrypt.compare(password, stored);
}

module.exports = { register, login };
