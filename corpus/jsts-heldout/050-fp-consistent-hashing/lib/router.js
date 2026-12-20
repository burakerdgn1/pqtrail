'use strict';

const { HashRing, createHash, randomBytes } = require('./ring');

const ring = new HashRing(['cache-a', 'cache-b', 'cache-c']);

exports.route = (key) => ring.locate(key);
exports.bucket = (key, buckets) => createHash('sha256'.length).update(key).digest() % buckets;
exports.jitter = () => randomBytes(1)[0] / 255;
