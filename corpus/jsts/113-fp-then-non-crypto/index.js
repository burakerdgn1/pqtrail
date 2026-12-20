const fakes = require('./fakes');
const sodium = require('libsodium-wrappers');

fakes.loadLocal().then((forge) => forge.md.sha1.create());
fakes.loadEither(process.env.REAL).then((forge) => forge.md.sha1.create());
fakes.mapped().then((forge) => forge.md.sha1.create());
fakes.loadReal().then(() => 'ok').then((forge) => forge.md.sha1.create());
fakes.loadReal().then(null, (forge) => forge.md.sha1.create());
fetch('/plugin').then((forge) => forge.md.sha1.create());
import('./fakes').then((forge) => forge.md.sha1.create());
sodium.ready.then((sodium) => sodium.crypto_secretbox_easy('m', 'n', 'k'));
