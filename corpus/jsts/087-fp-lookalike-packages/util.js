module.exports = { promisify: (fn) => async (...args) => fn(...args) };
