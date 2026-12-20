'use strict';

function createHash(seed) {
  let state = seed >>> 0;
  return {
    update(text) {
      for (let i = 0; i < text.length; i += 1) {
        state = Math.imul(state ^ text.charCodeAt(i), 16777619) >>> 0;
      }
      return this;
    },
    digest: () => state,
  };
}

const randomBytes = (n) => Array.from({ length: n }, () => Math.floor(Math.random() * 256));

class HashRing {
  constructor(nodes, replicas = 64) {
    this.points = nodes
      .flatMap((node) => Array.from({ length: replicas }, (_, i) => ({ node, at: this.hash(`${node}#${i}`) })))
      .sort((a, b) => a.at - b.at);
  }

  hash(key) {
    return createHash(2166136261).update(key).digest();
  }

  locate(key) {
    const at = this.hash(key);
    return (this.points.find((p) => p.at >= at) || this.points[0]).node;
  }
}

module.exports = { HashRing, createHash, randomBytes };
