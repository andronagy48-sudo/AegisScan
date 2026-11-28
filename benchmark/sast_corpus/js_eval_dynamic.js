// EXPECT: CWE-95
function runDynamic(expr) {
  return eval(expr);
}
