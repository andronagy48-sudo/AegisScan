// EXPECT: NONE
const { execFile } = require("child_process");
function listFilesSafe(dir) {
  execFile("ls", ["-la", dir]);
}
