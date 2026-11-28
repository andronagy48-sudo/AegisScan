// EXPECT: CWE-95
export function compileFormula(body: string): Function {
  return new Function("x", body);
}
