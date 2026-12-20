const express = require('express');
const { expressjwt } = require('express-jwt');

const app = express();
app.use('/api', expressjwt({ secret: process.env.PUBLIC_KEY, algorithms: ['RS256'] }));

module.exports = app;
