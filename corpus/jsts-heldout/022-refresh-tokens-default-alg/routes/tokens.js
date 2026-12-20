const express = require('express');
const jwt = require('jsonwebtoken');
const { promisify } = require('util');

const router = express.Router();
const REFRESH = { expiresIn: '30d', audience: 'refresh' };

router.post('/login', (req, res, next) => {
  const secret = req.app.get('jwtSecret');
  jwt.sign({ sub: req.user.id }, secret, { ...REFRESH }, (err, refreshToken) => {
    if (err) return next(err);
    const accessToken = jwt.sign({ sub: req.user.id, typ: 'access' }, secret, { expiresIn: 900 });
    res.json({ accessToken, refreshToken });
  });
});

router.post('/refresh', async (req, res) => {
  const secret = req.app.get('jwtSecret');
  const verifyAsync = promisify(jwt.verify);
  const claims = await verifyAsync(req.body.refreshToken, secret, { algorithms: ['HS256', 'HS512'], audience: 'refresh' });
  res.json({ accessToken: jwt.sign({ sub: claims.sub }, secret) });
});

router.get('/whoami', (req, res) => {
  res.json(jwt.decode(req.get('authorization').slice(7)));
});

module.exports = router;
