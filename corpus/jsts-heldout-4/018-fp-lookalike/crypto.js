'use strict';

function createHash() {
  return {
    update() {
      return this;
    },
    digest() {
      return 'not-a-digest';
    }
  };
}

module.exports = { createHash };
