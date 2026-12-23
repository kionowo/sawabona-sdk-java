package dev.sawabona.sdk;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal, dependency-free JSON parser + writer. The JDK ships no JSON API, and
 * this SDK only needs the small subset the Sawabona protocol uses. Parses into
 * Map&lt;String,Object&gt; / List&lt;Object&gt; / String / Double / Long / Boolean / null;
 * writes the same. Numbers that are integral are emitted without a decimal point
 * so request bodies match the other SDKs.
 */
public final class Json {
    private Json() {}

    // ---- parse ----
    public static Object parse(String s) {
        return parse(s, false);
    }

    /**
     * Like {@link #parse}, and also refuses a key written twice in one object
     * and a unicode escape in the surrogate range that is not a high
     * surrogate followed by an escaped low one. For a signed artefact, where a
     * parser that kept the last value would read another field than the signer
     * meant.
     */
    static Object parseStrict(String s) {
        return parse(s, true);
    }

    private static Object parse(String s, boolean strict) {
        P p = new P(s, strict);
        p.ws();
        Object v = p.value();
        p.ws();
        if (!p.end()) throw new IllegalArgumentException("trailing JSON at " + p.i);
        return v;
    }

    private static final class P {
        final String s; final boolean strict; int i;
        P(String s, boolean strict) { this.s = s; this.strict = strict; }
        boolean end() { return i >= s.length(); }
        char cur() { return s.charAt(i); }
        void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }

        Object value() {
            ws();
            char c = cur();
            switch (c) {
                case '{': return obj();
                case '[': return arr();
                case '"': return str();
                case 't': expect("true"); return Boolean.TRUE;
                case 'f': expect("false"); return Boolean.FALSE;
                case 'n': expect("null"); return null;
                default: return num();
            }
        }

        Map<String,Object> obj() {
            Map<String,Object> m = new LinkedHashMap<>();
            i++; ws();
            if (cur() == '}') { i++; return m; }
            while (true) {
                ws();
                String k = str();
                ws(); if (cur() != ':') throw err(":"); i++;
                if (strict && m.containsKey(k)) {
                    throw new IllegalArgumentException("JSON: key '" + k + "' written twice at " + i);
                }
                m.put(k, value());
                ws();
                char c = cur();
                if (c == ',') { i++; continue; }
                if (c == '}') { i++; break; }
                throw err(", or }");
            }
            return m;
        }

        List<Object> arr() {
            List<Object> a = new ArrayList<>();
            i++; ws();
            if (cur() == ']') { i++; return a; }
            while (true) {
                a.add(value());
                ws();
                char c = cur();
                if (c == ',') { i++; continue; }
                if (c == ']') { i++; break; }
                throw err(", or ]");
            }
            return a;
        }

        String str() {
            if (cur() != '"') throw err("\"");
            i++;
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = s.charAt(i++);
                if (c == '"') break;
                if (c == '\\') {
                    char e = s.charAt(i++);
                    switch (e) {
                        case '"': b.append('"'); break;
                        case '\\': b.append('\\'); break;
                        case '/': b.append('/'); break;
                        case 'b': b.append('\b'); break;
                        case 'f': b.append('\f'); break;
                        case 'n': b.append('\n'); break;
                        case 'r': b.append('\r'); break;
                        case 't': b.append('\t'); break;
                        case 'u': {
                            char u = hex4();
                            if (strict && Character.isSurrogate(u)) {
                                // Only a high surrogate, then an escaped low one.
                                if (!Character.isHighSurrogate(u) || !s.startsWith("\\u", i)) {
                                    throw err("a surrogate pair");
                                }
                                i += 2;
                                char low = hex4();
                                if (!Character.isLowSurrogate(low)) throw err("a low surrogate");
                                b.append(u);
                                u = low;
                            }
                            b.append(u);
                            break;
                        }
                        default: throw err("escape");
                    }
                } else {
                    b.append(c);
                }
            }
            return b.toString();
        }

        Object num() {
            int start = i;
            while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) i++;
            String t = s.substring(start, i);
            if (t.isEmpty()) throw err("value");
            if (t.indexOf('.') < 0 && t.indexOf('e') < 0 && t.indexOf('E') < 0) {
                try { return Long.parseLong(t); } catch (NumberFormatException ignore) { /* try unsigned */ }
                // Values in [2^63, 2^64) overflow signed long but are valid u64
                // (e.g. the challenge seed). Preserve the full 64-bit width as the
                // raw long bit pattern rather than losing precision to a double.
                if (t.indexOf('-') < 0) {
                    try { return Long.parseUnsignedLong(t); } catch (NumberFormatException ignore) { /* fall through */ }
                }
            }
            return Double.parseDouble(t);
        }

        char hex4() {
            String h = s.substring(i, i + 4);
            if (strict) {
                for (int j = 0; j < 4; j++) {
                    if ("0123456789abcdefABCDEF".indexOf(h.charAt(j)) < 0) throw err("hex digits");
                }
            }
            i += 4;
            return (char) Integer.parseInt(h, 16);
        }

        void expect(String lit) {
            if (!s.startsWith(lit, i)) throw err(lit);
            i += lit.length();
        }
        IllegalArgumentException err(String want) {
            return new IllegalArgumentException("JSON: expected " + want + " at " + i);
        }
    }

    // ---- write ----
    public static String write(Object v) {
        StringBuilder b = new StringBuilder();
        writeVal(b, v);
        return b.toString();
    }

    @SuppressWarnings("unchecked")
    private static void writeVal(StringBuilder b, Object v) {
        if (v == null) { b.append("null"); return; }
        if (v instanceof String) { writeStr(b, (String) v); return; }
        if (v instanceof Boolean) { b.append(v.toString()); return; }
        if (v instanceof Long || v instanceof Integer) { b.append(v.toString()); return; }
        if (v instanceof Number) {
            double d = ((Number) v).doubleValue();
            if (d == Math.rint(d) && !Double.isInfinite(d) && !Double.isNaN(d)) {
                // Integral value. (long) d saturates at Long.MAX_VALUE for magnitudes
                // above 2^63, silently corrupting large integers; route those through
                // BigDecimal to emit the exact integer digits without a decimal point.
                if (d >= -9.223372036854776E18 && d <= 9.223372036854776E18) {
                    b.append(Long.toString((long) d));
                } else {
                    b.append(new java.math.BigDecimal(d).toBigInteger().toString());
                }
            } else {
                b.append(Double.toString(d));
            }
            return;
        }
        if (v instanceof Map) {
            b.append('{');
            boolean first = true;
            for (Map.Entry<String,Object> e : ((Map<String,Object>) v).entrySet()) {
                if (!first) b.append(','); first = false;
                writeStr(b, e.getKey()); b.append(':'); writeVal(b, e.getValue());
            }
            b.append('}'); return;
        }
        if (v instanceof List) {
            b.append('[');
            boolean first = true;
            for (Object e : (List<Object>) v) { if (!first) b.append(','); first = false; writeVal(b, e); }
            b.append(']'); return;
        }
        throw new IllegalArgumentException("cannot serialize " + v.getClass());
    }

    private static void writeStr(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        b.append('"');
    }
}
