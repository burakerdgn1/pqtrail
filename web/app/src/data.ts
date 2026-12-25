/** Demo scan derived from demo/f4-uctan-uca-2026-12-18. No invented assets. */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus = "open" | "accepted" | "expired" | "resolved";

export type Occurrence = {
  location: string;
  line: number;
  snippet: string | null;
  snippetDigest: string | null;
  context: string;
};

export type Asset = {
  bomRef: string;
  name: string;
  primitive: string;
  source: string;
  resolution: "resolved" | "unresolved";
  occurrences: Occurrence[];
  fingerprint: string | null;
};

export type Finding = {
  id: string;
  ruleId: string;
  assetRef: string;
  assetName: string;
  severity: Severity;
  deadline: string;
  locations: { location: string; line: number }[];
  message: string;
  source: string;
  status: FindingStatus;
  acceptance: string | null;
  fingerprint: string | null;
  hashable: boolean;
};

export const scan = {
  target: "target",
  project: "F4 uçtan uca",
  policy: "tr-02102-1@2026-01",
  policyDigest: "sha256:b359804f7d726f438306f0d13b182043f6aa03b3b30747528d1771fe1c6257e4",
  cbomDigest: "sha256:8e31d2d1c874d4a81f50a60c153bd5f6fb71ed95370c93e8769584b5a147e309",
  resultDigest: "sha256:c1cffa25fa7b72317be93184a4b63527946ba504ee4e7e052665c3c855ab3f5c",
  evaluationDate: "2026-12-15",
  evaluationDateNote: "set with --date; not the day of the scan",
  threatYear: 2030,
  shelfLifeYears: 5,
  migrationYears: 3,
  resolved: 4,
  unresolved: 0,
  findings: { critical: 1, high: 0, medium: 1, low: 4, info: 0 },
  witnessTime: "2026-12-18T22:42:52Z",
  witnessName: "witness.example/w1",
  trustRoot: "sha256:95b0bc918545fe7143728e82590cd520ddfbd62907bae94507d651b23f99d627",
  moscaAtRisk: 2,
} as const;

export const assets: Asset[] = [
  {
    bomRef: "crypto:4aa5e170819a6cfb",
    name: "MD5",
    primitive: "hash",
    source: "jsts",
    resolution: "resolved",
    fingerprint: "sha256:a2e43cc601fdb581e1558b97ef0a923139eb57133905689bd7efa10f2dd8b666",
    occurrences: [
      {
        location: "src/hash.js",
        line: 2,
        snippet: "crypto.createHash('md5');",
        snippetDigest: "sha256:d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312",
        context: "node:crypto.createHash",
      },
    ],
  },
  {
    bomRef: "crypto:d5639b7cbdf15c7f",
    name: "ECDSA-SHA-256",
    primitive: "signature",
    source: "keyfile",
    resolution: "resolved",
    fingerprint: null,
    occurrences: [
      {
        location: "server.crt",
        line: 1,
        snippet: null,
        snippetDigest: null,
        context: "pem:x509.signature-algorithm",
      },
    ],
  },
  {
    bomRef: "crypto:417cb67e7dca9e99",
    name: "ECDSA-P-256",
    primitive: "signature",
    source: "keyfile",
    resolution: "resolved",
    fingerprint: null,
    occurrences: [
      {
        location: "server.crt",
        line: 1,
        snippet: null,
        snippetDigest: null,
        context: "pem:x509.public-key-algorithm",
      },
    ],
  },
  {
    bomRef: "crypto:28e44685abbdd4f9",
    name: "X.509 ECDSA-SHA-256",
    primitive: "certificate",
    source: "keyfile",
    resolution: "resolved",
    fingerprint: "sha256:0cb9ae2d3984d47d885f98af770c37db6077a44b8e7374b834993c61276e894e",
    occurrences: [
      {
        location: "server.crt",
        line: 1,
        snippet: null,
        snippetDigest: null,
        context: "pem:x509.certificate",
      },
    ],
  },
];

export const findings: Finding[] = [
  {
    id: "TR02102-1-MD5:crypto:4aa5e170819a6cfb",
    ruleId: "TR02102-1-MD5",
    assetRef: "crypto:4aa5e170819a6cfb",
    assetName: "MD5",
    severity: "critical",
    deadline: "",
    locations: [{ location: "src/hash.js", line: 2 }],
    message:
      'MD5 is not a recommended hash function: its 128-bit digest is below the 240 bits the TR calls for ("should be at least 240 bits for general applications") and it is not listed in Table 4.1.',
    source: "BSI TR-02102-1 2026-01, §1.1, 4 (Table 4.1), p. 19, 47",
    status: "accepted",
    acceptance: "bela, cem; until 2027-01-17",
    fingerprint: "sha256:a2e43cc601fdb581e1558b97ef0a923139eb57133905689bd7efa10f2dd8b666",
    hashable: true,
  },
  {
    id: "TR02102-1-EC-CURVE-UNKNOWN:crypto:d5639b7cbdf15c7f",
    ruleId: "TR02102-1-EC-CURVE-UNKNOWN",
    assetRef: "crypto:d5639b7cbdf15c7f",
    assetName: "ECDSA-SHA-256",
    severity: "medium",
    deadline: "",
    locations: [{ location: "server.crt", line: 1 }],
    message:
      "The elliptic curve or its group order could not be determined; at least 250 bits are recommended (q >= 2^250). Check by hand.",
    source: "BSI TR-02102-1 2026-01, §2.3.6, 5.3.3, p. 37, 54",
    status: "open",
    acceptance: null,
    fingerprint: null,
    hashable: false,
  },
  {
    id: "TR02102-1-EC-PARAMS:crypto:417cb67e7dca9e99",
    ruleId: "TR02102-1-EC-PARAMS",
    assetRef: "crypto:417cb67e7dca9e99",
    assetName: "ECDSA-P-256",
    severity: "low",
    deadline: "",
    locations: [{ location: "server.crt", line: 1 }],
    message:
      "EC system parameters nist/P-256 are not among the recommended parameters of Table B.3 (brainpoolP256r1, brainpoolP320r1, brainpoolP384r1, brainpoolP512r1).",
    source: "BSI TR-02102-1 2026-01, §B.3 (Table B.3), p. 75",
    status: "open",
    acceptance: null,
    fingerprint: null,
    hashable: false,
  },
  {
    id: "TR02102-1-CLASSIC-SIG:crypto:28e44685abbdd4f9",
    ruleId: "TR02102-1-CLASSIC-SIG",
    assetRef: "crypto:28e44685abbdd4f9",
    assetName: "X.509 ECDSA-SHA-256",
    severity: "low",
    deadline: "2035-12-31",
    locations: [{ location: "server.crt", line: 1 }],
    message:
      "Classical (not quantum-safe) signature mechanisms are only recommended until the end of 2035; plan migration to (hybrid) quantum-safe signatures.",
    source: "BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52",
    status: "open",
    acceptance: null,
    fingerprint: "sha256:0cb9ae2d3984d47d885f98af770c37db6077a44b8e7374b834993c61276e894e",
    hashable: true,
  },
  {
    id: "TR02102-1-CLASSIC-SIG:crypto:417cb67e7dca9e99",
    ruleId: "TR02102-1-CLASSIC-SIG",
    assetRef: "crypto:417cb67e7dca9e99",
    assetName: "ECDSA-P-256",
    severity: "low",
    deadline: "2035-12-31",
    locations: [{ location: "server.crt", line: 1 }],
    message:
      "Classical (not quantum-safe) signature mechanisms are only recommended until the end of 2035; plan migration to (hybrid) quantum-safe signatures.",
    source: "BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52",
    status: "open",
    acceptance: null,
    fingerprint: null,
    hashable: false,
  },
  {
    id: "TR02102-1-CLASSIC-SIG:crypto:d5639b7cbdf15c7f",
    ruleId: "TR02102-1-CLASSIC-SIG",
    assetRef: "crypto:d5639b7cbdf15c7f",
    assetName: "ECDSA-SHA-256",
    severity: "low",
    deadline: "2035-12-31",
    locations: [{ location: "server.crt", line: 1 }],
    message:
      "Classical (not quantum-safe) signature mechanisms are only recommended until the end of 2035; plan migration to (hybrid) quantum-safe signatures.",
    source: "BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52",
    status: "open",
    acceptance: null,
    fingerprint: null,
    hashable: false,
  },
];

export const milestones = [
  { date: "2027-06-30", source: "BaFin AM 11/2026, 3.1 Abs. 2", titleEn: "First PQC roadmap approved by the management body", titleDe: "Erste PQC-Roadmap vom Leitungsorgan gebilligt" },
  { date: "2027-12-31", source: "BaFin AM 11/2026, 3.1 Abs. 2", titleEn: "Governance in place", titleDe: "Governance eingerichtet" },
  { date: "2028-12-31", source: "BaFin AM 11/2026, 3.3 Abs. 2", titleEn: "Complete cryptographic inventory", titleDe: "Vollständiges kryptographisches Inventar" },
  { date: "2030-12-31", source: "BaFin AM 11/2026, 3.4 Abs. 2", titleEn: "Especially critical systems migrated", titleDe: "Besonders kritische Systeme migriert" },
  { date: "2031-12-31", source: "BSI TR-02102-1 2026-01, §2.1", titleEn: "Classical key agreement no longer recommended alone", titleDe: "Klassischer Schlüsselaustausch allein nicht mehr empfohlen" },
  { date: "2035-12-31", source: "BSI TR-02102-1 2026-01, §2.1, 5.3", titleEn: "Classical signatures no longer recommended", titleDe: "Klassische Signaturen nicht mehr empfohlen" },
];

export const decisions = {
  risk: {
    id: "sha256:709b4cb2427cdddfe55d0a346b3642132711dbc51740334509fa6e4b32dd3e62",
    kind: "risk-acceptance" as const,
    requester: "ada",
    fingerprint: "sha256:a2e43cc601fdb581e1558b97ef0a923139eb57133905689bd7efa10f2dd8b666",
    severity: "critical" as const,
    issued: "2026-12-18",
    expires: "2027-01-17",
    reason: "md5 remains in the demo fixture",
    required: 2,
    approvals: ["bela", "cem"],
    revokedInLaterScan: true,
  },
  action: {
    id: "sha256:5d4d6ff08f101e4c73dd8c6ef09ca7cf138238228fc818fa4cd06f80651b2470",
    kind: "action" as const,
    requester: "ada",
    actionType: "rotate-tls",
    target: "server.crt",
    parametersDigest: "sha256:cbfda3478cb8cbf0acc61be7f266e21cf55558529075c2829dc0fd1baa35bdf6",
    severity: "low" as const,
    issued: "2026-12-18",
    expires: "2027-01-17",
    reason: "rotate the demo certificate",
    required: 1,
    approvals: ["bela"],
    consumed: true,
    secondConsume: "HTTP 409: approval already consumed",
  },
};

export const approveCommand =
  "pqtrail approve --log ./pqtrail-log --log-keys ./pqtrail-keys --keys ./approver-keys --trust ./trust.json --trust-root sha256:95b0bc918545fe7143728e82590cd520ddfbd62907bae94507d651b23f99d627 --request ./risk-request.json --out ./risk-approval.json";

export const requestCommand =
  "pqtrail request --log ./pqtrail-log --log-keys ./pqtrail-keys --keys ./requester-keys --trust ./trust.json --trust-root sha256:95b0bc918545fe7143728e82590cd520ddfbd62907bae94507d651b23f99d627 --witness-url http://127.0.0.1:8082 --witness ./witness.vkey --out ./risk-request.json --kind risk-acceptance --severity SEV --expires YYYY-MM-DD --reason TEXT --fingerprint sha256:HEX";

export const revokeCommand =
  "pqtrail revoke --log ./pqtrail-log --log-keys ./pqtrail-keys --keys ./approver-keys --trust ./trust.json --trust-root sha256:95b0bc918545fe7143728e82590cd520ddfbd62907bae94507d651b23f99d627 --request ./risk-request.json --witness-url http://127.0.0.1:8082 --witness ./witness.vkey --out ./risk-revoke.json";

export const approveActionCommand =
  "pqtrail approve --log ./pqtrail-log --log-keys ./pqtrail-keys --keys ./approver-keys --trust ./trust.json --trust-root sha256:95b0bc918545fe7143728e82590cd520ddfbd62907bae94507d651b23f99d627 --request ./action-request.json --out ./action-approval.json";

export type MoscaView = { x: number; y: number; z: number; atRisk: boolean } | null;

export type TimelineAsset = {
  name: string;
  bomRef: string;
  deadline: string;
  group: "now" | "2035";
  mosca: MoscaView;
  locations: string;
};

/** Roadmap rows from demo/f4-uctan-uca-2026-12-18/out/report.md. */
export const timelineAssets: TimelineAsset[] = [
  {
    name: "MD5",
    bomRef: "crypto:4aa5e170819a6cfb",
    deadline: "",
    group: "now",
    mosca: null,
    locations: "src/hash.js:2",
  },
  {
    name: "ECDSA-SHA-256",
    bomRef: "crypto:d5639b7cbdf15c7f",
    deadline: "",
    group: "now",
    mosca: { x: 5, y: 3, z: 4, atRisk: true },
    locations: "server.crt:1",
  },
  {
    name: "ECDSA-P-256",
    bomRef: "crypto:417cb67e7dca9e99",
    deadline: "2035-12-31",
    group: "2035",
    mosca: { x: 5, y: 3, z: 4, atRisk: true },
    locations: "server.crt:1",
  },
  {
    name: "X.509 ECDSA-SHA-256",
    bomRef: "crypto:28e44685abbdd4f9",
    deadline: "2035-12-31",
    group: "2035",
    mosca: null,
    locations: "server.crt:1",
  },
];

export const deadlineBoard = [
  { id: "now", label: "actNow", count: 2 },
  { id: "2027", label: "by2027", count: 0 },
  { id: "2028", label: "by2028", count: 0 },
  { id: "2030", label: "by2030", count: 0 },
  { id: "2031", label: "by2031", count: 0 },
  { id: "2035", label: "by2035", count: 2 },
] as const;
