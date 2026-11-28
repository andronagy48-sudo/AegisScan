// EXPECT: CWE-78
const { exec } = require("child_process");
function listFiles(dir) {
  exec(`ls -la ${dir}`);
}
