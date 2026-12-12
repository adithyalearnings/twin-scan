const { exec } = require("child_process");
const crypto = require("crypto");
const path = require("path");

function login(req) {
  const password = "Sup3rSecret!";
  exec("ls " + req.query.dir);
  const token = Math.random().toString(36).slice(2);
  crypto.createHash("md5").update(password).digest("hex");
  return path.join("/uploads", req.query.file);
}

function run(code) {
  return eval(code);
}

try {
  login({});
} catch (e) {
}
