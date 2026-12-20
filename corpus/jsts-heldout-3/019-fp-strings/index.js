const HELP = 'Call crypto.createHash("sha256") only on the server.';
const SAMPLE = `crypto.createCipheriv('aes-256-gcm', key, iv)`;

function docs() {
  return HELP + ' ' + SAMPLE;
}

module.exports = { docs };
