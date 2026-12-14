// Structural inventory of outward Apex DTO methods, not @AuraEnabled members.
// Mask strings/comments without shifting offsets, then balance method braces.
export function inventoryAuraDtoBoundaries(files) {
  const methods = [];
  for (const [file, source] of Object.entries(files)) {
    const masked = source.replace(
      /\/\*[\s\S]*?\*\/|\/\/[^\r\n]*|'(?:\\.|[^'\\])*'/gu,
      (value) => value.replace(/[^\r\n]/gu, " ")
    );
    const declaration =
      /@AuraEnabled(?:\([^)]*\))?\s+(?:public|global)\s+static\s+([\w.<>,\s]+?)\s+(\w+)\s*\([^)]*\)\s*\{/gu;
    for (const match of masked.matchAll(declaration)) {
      const type = match[1].replace(/\s/gu, "");
      if (
        /^(?:void|Boolean|Integer|Long|Decimal|Double|Date|Datetime|Time|Id|String)$/u.test(
          type
        )
      )
        continue;
      let end = match.index + match[0].length;
      const start = end;
      let depth = 1;
      while (end < masked.length && depth) {
        if (masked[end] === "{") depth++;
        if (masked[end] === "}") depth--;
        end++;
      }
      const returns = [
        ...masked.slice(start, end - 1).matchAll(/\breturn\s+([^;]+);/gu)
      ].map((item) => item[1].trim());
      const unsafe = returns.filter(
        (expression) =>
          expression !== "null" && !isFinalSanitisedCall(expression)
      );
      methods.push({
        file,
        name: match[2],
        type,
        returns: returns.length,
        safe: depth === 0 && returns.length > 0 && unsafe.length === 0
      });
    }
  }
  return methods;
}

function isFinalSanitisedCall(expression) {
  const prefix = expression.match(
    /^\([\w.<>,\s]+\)\s*SecurityIpAddressSanitizer\.sanitiseDto\(/u
  );
  if (!prefix) return false;
  let depth = 1;
  let index = prefix[0].length;
  while (index < expression.length && depth) {
    if (expression[index] === "(") depth++;
    if (expression[index] === ")") depth--;
    index++;
  }
  return depth === 0 && index === expression.length;
}
