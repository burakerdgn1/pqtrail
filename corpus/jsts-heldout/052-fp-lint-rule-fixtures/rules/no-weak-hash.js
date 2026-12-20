'use strict';

const WEAK = new Set(['md5', 'sha1']);

module.exports = {
  meta: { type: 'problem', messages: { weak: "Do not call crypto.createHash('{{name}}')" } },
  create(context) {
    return {
      "CallExpression[callee.property.name='createHash']"(node) {
        const [arg] = node.arguments;
        if (arg && WEAK.has(String(arg.value).toLowerCase())) {
          context.report({ node, messageId: 'weak', data: { name: arg.value } });
        }
      },
    };
  },
};
