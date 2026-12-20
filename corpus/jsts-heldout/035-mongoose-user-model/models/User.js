const mongoose = require('mongoose');
const bcrypt = require('bcrypt');

const SALT_WORK_FACTOR = 12;

const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true, lowercase: true },
  password: { type: String, required: true },
  hash: { type: String, default: null },
}, { timestamps: true });

userSchema.pre('save', async function preSave(next) {
  if (!this.isModified('password')) return next();
  try {
    const salt = await bcrypt.genSalt(SALT_WORK_FACTOR);
    this.password = await bcrypt.hash(this.password, salt);
    return next();
  } catch (err) {
    return next(err);
  }
});

userSchema.methods.comparePassword = function comparePassword(candidate, cb) {
  bcrypt.compare(candidate, this.password, (err, same) => (err ? cb(err) : cb(null, same)));
};

userSchema.statics.login = async function login(email, password) {
  const user = await this.findOne({ email });
  return user && bcrypt.compareSync(password, user.password) ? user : null;
};

module.exports = mongoose.model('User', userSchema);
