// Deliberate attack inputs assembled from components; no runtime/guard import.
export function* overlapAttackCorpus() {
  const roots = [
    [203, 0, 113],
    [127, 0, 0],
    [192, 0, 2]
  ];
  const octets = [...Array(300).keys(), 770, 779, 999];
  const suffixes = ["", "a", "f", "ab", "abc", "abcd", "dead"];
  const mapped = ["", "", "ffff", ""].join(":");
  const nat64 = ["64", "ff9b", "", ""].join(":");
  const tails = ["", "1", "beef", ":1"];
  for (const root of roots) {
    for (const octet of octets) {
      const ipv4 = [...root, octet].join(".");
      for (const suffix of suffixes) {
        for (const tail of tails) {
          const overlap = ipv4 + suffix + "::" + tail;
          // Raw adjacency, mapped tails, NAT64 tails, and nested brackets.
          yield overlap;
          yield "Blocked " + overlap + " retried";
          yield mapped + overlap;
          yield nat64 + overlap;
          yield "[[" + overlap + "]]";
        }
      }
      // Multiple overlapping/adjacent ranges and a trailing shrinking octet.
      yield ipv4 + "abc" + "::" + "1" + ipv4 + "f" + "::" + " " + ipv4 + "9";
      yield "[" + ipv4 + "abc" + "::" + "1][" + nat64 + ipv4 + "9]";
    }
  }
}
