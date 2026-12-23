// A minimal Java implementation of a chunk of the agent-lineage rules, run through
// tools/run_external.py. JDK 17+, no build tool, no frameworks, no external libraries:
//
//     javac Runner.java
//     python3 tools/run_external.py --cmd "java -cp examples/java-runner Runner" \
//         --expectations examples/java-runner/expectations.json
//
// What it checks: Ed25519 signatures (java.security's own "Ed25519" support -- no custom
// crypto, no extra crypto library, per the project's own rule), chain linkage (prev hashes,
// issuer/subject matching, no repeated agent), scope narrowing, expiry/nbf/iat (exp after both), a proof's
// 300-second lifetime cap, max_depth (both the server limit and a record's own claim), trust
// anchors (the object form: several keys, rotation, expiry, max_scope), audience, nonce
// replay (one cache per process run, i.e. per vector file, matching the vector file format),
// and the identifier grammar (iss/sub/aud/tool/scope).
//
// What it deliberately does NOT check, and why (see expectations.json for the exact vectors):
//   - the args digest: that needs RFC 8785 JCS, and this example has no JSON-canonicalization
//     library (to stay dependency-free); it only compares the proof's own `tool` claim against
//     the tool name, never the arguments. Vectors whose answer hinges only on the digest are
//     "not expressible" here.
//   - identity_check / allowed_identities, token binding (ath), and strict canonical-base64url
//     malleability (this decodes base64url the ordinary lenient way): also "not expressible".
//   - libsodium-grade weak-key rejection (small-order points, non-canonical encodings): the
//     JDK's own Ed25519 support is used as-is, with no extra validation, so it may be more
//     lenient than agent-lineage's own Python verifier here.
//
// The JSON parser below is a few dozen lines, written for this fixed vector format, not a
// general-purpose library. It is ordinary application code, not cryptography, so it is not
// covered by the "no custom crypto" rule.
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import java.util.regex.Pattern;

public class Runner {

    // ---------------------------------------------------------------- minimal JSON parser ----

    static final class Json {
        final String s;
        int i = 0;

        Json(String s) { this.s = s; }

        Object parse() {
            skipWs();
            Object v = value();
            skipWs();
            return v;
        }

        void skipWs() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }

        Object value() {
            skipWs();
            char c = s.charAt(i);
            if (c == '{') return object();
            if (c == '[') return array();
            if (c == '"') return string();
            if (c == 't') { i += 4; return Boolean.TRUE; }
            if (c == 'f') { i += 5; return Boolean.FALSE; }
            if (c == 'n') { i += 4; return null; }
            return number();
        }

        Map<String, Object> object() {
            Map<String, Object> m = new LinkedHashMap<>();
            i++; skipWs();
            if (s.charAt(i) == '}') { i++; return m; }
            while (true) {
                skipWs();
                String key = string();
                skipWs(); i++; // ':'
                m.put(key, value());
                skipWs();
                if (s.charAt(i) == ',') { i++; continue; }
                i++; // '}'
                return m;
            }
        }

        List<Object> array() {
            List<Object> l = new ArrayList<>();
            i++; skipWs();
            if (s.charAt(i) == ']') { i++; return l; }
            while (true) {
                l.add(value());
                skipWs();
                if (s.charAt(i) == ',') { i++; continue; }
                i++; // ']'
                return l;
            }
        }

        String string() {
            i++; // opening quote
            StringBuilder sb = new StringBuilder();
            while (s.charAt(i) != '"') {
                char c = s.charAt(i);
                if (c == '\\') {
                    i++;
                    char e = s.charAt(i);
                    switch (e) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'n': sb.append('\n'); break;
                        case 't': sb.append('\t'); break;
                        case 'r': sb.append('\r'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'u':
                            sb.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16));
                            i += 4;
                            break;
                        default: sb.append(e);
                    }
                    i++;
                } else {
                    sb.append(c);
                    i++;
                }
            }
            i++; // closing quote
            return sb.toString();
        }

        Object number() {
            int start = i;
            if (s.charAt(i) == '-') i++;
            while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            boolean isFloat = false;
            if (i < s.length() && s.charAt(i) == '.') {
                isFloat = true; i++;
                while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                isFloat = true; i++;
                if (s.charAt(i) == '+' || s.charAt(i) == '-') i++;
                while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            }
            String num = s.substring(start, i);
            if (isFloat) return Double.parseDouble(num);
            try {
                return Long.parseLong(num);
            } catch (NumberFormatException e) {
                return Double.parseDouble(num);
            }
        }
    }

    // ---------------------------------------------------------------- base64url / sha256 ------

    static byte[] b64u(String s) {
        int pad = (4 - s.length() % 4) % 4;
        return Base64.getUrlDecoder().decode(s + "=".repeat(pad));
    }

    static String b64uEncode(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    static byte[] sha256(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    static String digest(String token) throws Exception {
        return b64uEncode(sha256(token.getBytes(StandardCharsets.UTF_8)));
    }

    // ---------------------------------------------------------------- Ed25519 ------------------

    static PublicKey publicKeyFromRaw(byte[] raw) throws Exception {
        if (raw.length != 32) throw new IllegalArgumentException("not 32 bytes");
        boolean xOdd = (raw[31] & 0x80) != 0;
        byte[] yLe = raw.clone();
        yLe[31] &= 0x7f;
        byte[] yBe = new byte[32];
        for (int k = 0; k < 32; k++) yBe[k] = yLe[31 - k];
        BigInteger y = new BigInteger(1, yBe);
        EdECPublicKeySpec spec = new EdECPublicKeySpec(new NamedParameterSpec("Ed25519"), new EdECPoint(xOdd, y));
        return KeyFactory.getInstance("EdDSA").generatePublic(spec);
    }

    static boolean verify(String token, PublicKey key) throws Exception {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) return false;
        Signature v = Signature.getInstance("Ed25519");
        v.initVerify(key);
        v.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8));
        return v.verify(b64u(parts[2]));
    }

    // ---------------------------------------------------------------- claim helpers -----------

    static final Pattern AGENT_ID = Pattern.compile("^[A-Za-z0-9._:-]{1,128}$");
    static final Pattern TOOL_ID = Pattern.compile("^[A-Za-z0-9._:/-]{1,128}$");
    static final int SKEW = 5;
    static final int MAX_PROOF_LIFETIME = 300;
    static final int MAX_TOKEN_CHARS = 8192;
    static final int MAX_CHAIN_CHARS = 65536;

    @SuppressWarnings("unchecked")
    static Map<String, Object> asMap(Object o) { return (o instanceof Map) ? (Map<String, Object>) o : null; }

    @SuppressWarnings("unchecked")
    static List<Object> asList(Object o) { return (o instanceof List) ? (List<Object>) o : null; }

    static String asString(Object o) { return (o instanceof String) ? (String) o : null; }

    static Long asLong(Object o) { return (o instanceof Long) ? (Long) o : null; }

    static List<String> asStringList(Object o) {
        List<Object> l = asList(o);
        if (l == null) return null;
        List<String> out = new ArrayList<>();
        for (Object x : l) {
            if (!(x instanceof String)) return null;
            out.add((String) x);
        }
        return out;
    }

    static Map<String, Object> decodePayload(String token) {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) return null;
        try {
            return asMap(new Json(new String(b64u(parts[1]), StandardCharsets.UTF_8)).parse());
        } catch (Exception e) {
            return null;
        }
    }

    static Map<String, Object> decodeHeader(String token) {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) return null;
        try {
            return asMap(new Json(new String(b64u(parts[0]), StandardCharsets.UTF_8)).parse());
        } catch (Exception e) {
            return null;
        }
    }

    static boolean headerOk(Map<String, Object> header, String typ) {
        if (header == null) return false;
        if (!header.keySet().equals(Set.of("alg", "typ"))) return false;
        return "EdDSA".equals(header.get("alg")) && typ.equals(header.get("typ"));
    }

    /** null = ok, otherwise the error code. */
    static String timeOk(Map<String, Object> claims, long now) {
        Long iat = asLong(claims.get("iat")), exp = asLong(claims.get("exp"));
        if (iat == null || exp == null) return "malformed";
        if (iat > now + SKEW) return "not_yet_valid";
        Long nbf = null;
        Object nbfObj = claims.get("nbf");
        if (nbfObj != null) {
            nbf = asLong(nbfObj);
            if (nbf == null) return "malformed";
            if (nbf > now + SKEW) return "not_yet_valid";
        }
        if (exp <= iat || (nbf != null && exp <= nbf)) return "malformed";  // never valid at any moment
        if (exp <= now) return "expired";
        return null;
    }

    static String delegationClaimsOk(Map<String, Object> c) {
        if (c == null) return "malformed";
        String iss = asString(c.get("iss")), sub = asString(c.get("sub")), cnf = asString(c.get("cnf"));
        if (iss == null || !AGENT_ID.matcher(iss).matches()) return "malformed";
        if (sub == null || !AGENT_ID.matcher(sub).matches()) return "malformed";
        if (cnf == null) return "malformed";
        List<String> scope = asStringList(c.get("scope"));
        if (scope == null) return "malformed";
        for (String t : scope) if (!TOOL_ID.matcher(t).matches()) return "malformed";
        if (asLong(c.get("iat")) == null || asLong(c.get("exp")) == null) return "malformed";
        if (c.containsKey("max_depth") && asLong(c.get("max_depth")) == null) return "malformed";
        if (c.containsKey("nbf") && asLong(c.get("nbf")) == null) return "malformed";
        if (c.containsKey("prev") && asString(c.get("prev")) == null) return "malformed";
        return null;
    }

    static String proofClaimsOk(Map<String, Object> p) {
        if (p == null) return "malformed";
        String iss = asString(p.get("iss")), aud = asString(p.get("aud")), tool = asString(p.get("tool"));
        if (iss == null || !AGENT_ID.matcher(iss).matches()) return "malformed";
        if (aud == null || !AGENT_ID.matcher(aud).matches()) return "malformed";
        if (tool == null || !TOOL_ID.matcher(tool).matches()) return "malformed";
        if (asString(p.get("args")) == null || asString(p.get("chain")) == null) return "malformed";
        String nonce = asString(p.get("nonce"));
        if (nonce == null || nonce.isEmpty()) return "malformed";
        if (asLong(p.get("iat")) == null || asLong(p.get("exp")) == null) return "malformed";
        if (p.containsKey("nbf") && asLong(p.get("nbf")) == null) return "malformed";
        return null;
    }

    // ---------------------------------------------------------------- trust anchors -----------

    /** null = the root id is not in trust_anchors at all (unknown_root); otherwise the live
     * (non-expired) keys, which may be an empty list (also unknown_root: every key expired). */
    static List<PublicKey> liveAnchorKeys(Map<String, Object> trustAnchors, String rootId, long now) throws Exception {
        if (!trustAnchors.containsKey(rootId)) return null;
        Object entry = trustAnchors.get(rootId);
        List<PublicKey> live = new ArrayList<>();
        String flat = asString(entry);
        if (flat != null) {
            live.add(publicKeyFromRaw(b64u(flat)));
            return live;
        }
        Map<String, Object> obj = asMap(entry);
        if (obj == null) return new ArrayList<>(); // malformed shape: treat as "no usable key"
        List<Object> keys = asList(obj.get("keys"));
        if (keys == null) return new ArrayList<>();
        for (Object ko : keys) {
            Map<String, Object> km = asMap(ko);
            if (km == null) continue;
            Object notAfter = km.get("not_after");
            if (notAfter != null) {
                Long na = asLong(notAfter);
                if (na == null || na <= now) continue;
            }
            String key = asString(km.get("key"));
            if (key == null) continue;
            try {
                live.add(publicKeyFromRaw(b64u(key)));
            } catch (Exception ignore) {
                // an unusable key never gets to accept anything
            }
        }
        return live;
    }

    static List<String> anchorMaxScope(Map<String, Object> trustAnchors, String rootId) {
        Map<String, Object> obj = asMap(trustAnchors.get(rootId));
        if (obj == null) return null;
        return asStringList(obj.get("max_scope"));
    }

    // ---------------------------------------------------------------- the rules ----------------

    static String verifyOne(List<String> chain, String proof, String tool, Object args, long now,
                            Map<String, Object> trustAnchors, long maxDepth, Set<String> replaySeen) {
        try {
            if (chain == null || chain.isEmpty()) return "malformed";
            long total = 0;
            for (String t : chain) {
                if (t.length() > MAX_TOKEN_CHARS) return "malformed";
                total += t.length();
            }
            if (total > MAX_CHAIN_CHARS) return "malformed";
            if (proof == null || proof.length() > MAX_TOKEN_CHARS) return "malformed";

            Map<String, Object> rootClaims = decodePayload(chain.get(0));
            String rootId = rootClaims != null ? asString(rootClaims.get("iss")) : null;
            if (rootId == null) return "malformed";
            List<PublicKey> anchorKeys = liveAnchorKeys(trustAnchors, rootId, now);
            if (anchorKeys == null) return "unknown_root";

            Map<String, Object> header0 = decodeHeader(chain.get(0));
            if (!headerOk(header0, "al-delegation+jwt")) return "malformed";
            boolean rootVerified = false;
            for (PublicKey k : anchorKeys) {
                if (verify(chain.get(0), k)) { rootVerified = true; break; }
            }
            if (!rootVerified) return anchorKeys.isEmpty() ? "unknown_root" : "bad_signature";

            String err = delegationClaimsOk(rootClaims);
            if (err != null) return err;
            if (rootClaims.containsKey("prev")) return "broken_link";
            err = timeOk(rootClaims, now);
            if (err != null) return err;
            List<String> rootScope = asStringList(rootClaims.get("scope"));
            List<String> maxScope = anchorMaxScope(trustAnchors, rootId);
            if (maxScope != null && !maxScope.containsAll(rootScope)) return "scope_widened";

            Map<String, Object> parent = rootClaims;
            String prevToken = chain.get(0);
            String signerId = asString(rootClaims.get("sub"));
            PublicKey signerKey = publicKeyFromRaw(b64u(asString(rootClaims.get("cnf"))));
            Set<String> subjects = new HashSet<>();
            subjects.add(rootId);
            subjects.add(signerId);
            long effectiveMaxDepth = maxDepth;
            if (rootClaims.containsKey("max_depth")) {
                long m = asLong(rootClaims.get("max_depth"));
                if (m < 1) return "malformed";
                effectiveMaxDepth = Math.min(effectiveMaxDepth, m);
            }
            if (chain.size() > effectiveMaxDepth) return "depth_exceeded";

            for (int i = 1; i < chain.size(); i++) {
                String token = chain.get(i);
                Map<String, Object> header = decodeHeader(token);
                if (!headerOk(header, "al-delegation+jwt")) return "malformed";
                if (!verify(token, signerKey)) return "wrong_signer";
                Map<String, Object> claims = decodePayload(token);
                err = delegationClaimsOk(claims);
                if (err != null) return err;
                err = timeOk(claims, now);
                if (err != null) return err;
                if (!signerId.equals(claims.get("iss"))) return "broken_link";
                String sub = asString(claims.get("sub"));
                if (subjects.contains(sub)) return "broken_link";
                if (!digest(prevToken).equals(claims.get("prev"))) return "broken_link";
                List<String> scope = asStringList(claims.get("scope"));
                List<String> parentScope = asStringList(parent.get("scope"));
                if (!parentScope.containsAll(scope)) return "scope_widened";
                if (asLong(claims.get("exp")) > asLong(parent.get("exp"))) return "expiry_widened";
                Long parentLimit = parent.containsKey("max_depth") ? asLong(parent.get("max_depth")) : null;
                Long limit = claims.containsKey("max_depth") ? asLong(claims.get("max_depth")) : null;
                if (parentLimit != null && (limit == null || limit > parentLimit)) return "scope_widened";
                if (limit != null) {
                    if (limit < 1) return "malformed";
                    effectiveMaxDepth = Math.min(effectiveMaxDepth, limit);
                    if (chain.size() > effectiveMaxDepth) return "depth_exceeded";
                }
                parent = claims;
                prevToken = token;
                signerId = sub;
                subjects.add(sub);
                signerKey = publicKeyFromRaw(b64u(asString(claims.get("cnf"))));
            }

            Map<String, Object> headerP = decodeHeader(proof);
            if (!headerOk(headerP, "al-proof+jwt")) return "malformed";
            if (!verify(proof, signerKey)) return "bad_signature";
            Map<String, Object> p = decodePayload(proof);
            err = proofClaimsOk(p);
            if (err != null) return err;
            Long iat = asLong(p.get("iat")), exp = asLong(p.get("exp"));
            if (exp - iat > MAX_PROOF_LIFETIME) return "malformed";
            err = timeOk(p, now);
            if (err != null) return err;
            if (!signerId.equals(p.get("iss"))) return "wrong_signer";
            if (!p.get("tool").equals(tool)) return "proof_not_bound";
            if (!digest(prevToken).equals(p.get("chain"))) return "proof_not_bound";
            List<String> lastScope = asStringList(parent.get("scope"));
            if (!lastScope.contains(tool)) return "tool_not_in_scope";
            String key = signerId + "\u0001" + p.get("nonce");
            if (!replaySeen.add(key)) return "replayed";
            return "ok";
        } catch (Exception e) {
            return "refused"; // fail closed: anything we did not anticipate is still refused
        }
    }

    // ---------------------------------------------------------------- main ---------------------

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        StringBuilder sb = new StringBuilder();
        byte[] buf = new byte[8192];
        int n;
        while ((n = System.in.read(buf)) != -1) sb.append(new String(buf, 0, n, StandardCharsets.UTF_8));
        Map<String, Object> doc = (Map<String, Object>) new Json(sb.toString()).parse();

        Map<String, Object> trustAnchors = asMap(doc.get("trust_anchors"));
        String audience = asString(doc.get("audience"));
        long now = asLong(doc.get("now"));
        long maxDepth = doc.containsKey("max_depth") ? asLong(doc.get("max_depth")) : 5;
        Set<String> replaySeen = new HashSet<>();

        for (Object callObj : asList(doc.get("calls"))) {
            Map<String, Object> call = asMap(callObj);
            List<String> chain = asStringList(call.get("chain"));
            String proof = asString(call.get("proof"));
            String tool = asString(call.get("tool"));
            String result = verifyOne(chain, proof, tool, call.get("args"), now, trustAnchors, maxDepth, replaySeen);
            if (!"ok".equals(result)) {
                System.out.println(result);
                continue;
            }
            // audience is checked last, after the rules above all passed, exactly like the
            // Python verifier checks it on the decoded proof.
            Map<String, Object> p = decodePayload(proof);
            if (p != null && !audience.equals(p.get("aud"))) {
                System.out.println("wrong_audience");
            } else {
                System.out.println("ok");
            }
        }
    }
}
