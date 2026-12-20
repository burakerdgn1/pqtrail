exports.sha1 = (text) => [...text].reduce((acc, ch) => (acc * 31 + ch.charCodeAt(0)) % 64, 0);
