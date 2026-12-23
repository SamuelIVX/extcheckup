const cp = require('child_process');
const path = '.ssh/id_rsa';
function run(cmd) {
  return cp.exec(cmd) + eval('1+1') + path;
}
module.exports = { run };
