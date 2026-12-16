// Rule pack: deserialization — unsafe deserialization, RCE-capable loaders,
// dangerous type handling and dynamic code loading from data.
const PY = ['python']
const JAVA = ['java', 'kotlin', 'scala']
const PHP = ['php']
const RB = ['ruby']
const JS = ['javascript', 'typescript']
const CS = ['csharp']

export default [
  // ── Python ───────────────────────────────────────────────────────────────
  {
    id: 'py-pickle-load', severity: 'critical', confidence: 'high', category: 'deserialization',
    languages: PY, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization', 'pickle'],
    pattern: String.raw`\b(pickle|cPickle|_pickle|dill)\.(loads?|Unpickler|load)\s*\(`,
    notContext: String.raw`pickletools`,
    message: 'Pickle deserializes data',
    remediation: 'Use JSON or a safe format; if pickle is unavoidable, only load data you generated and signed (e.g. HMAC).',
  },
  {
    id: 'py-yaml-unsafe-load', severity: 'critical', confidence: 'high', category: 'deserialization',
    languages: PY, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization', 'yaml'],
    pattern: String.raw`\byaml\.(load|load_all|full_load|unsafe_load|unsafe_load_all)\s*\(`,
    notContext: String.raw`Loader\s*=\s*yaml\.(SafeLoader|CSafeLoader|FullLoader|CFullLoader)|yaml\.safe_load`,
    message: 'PyYAML load without a safe loader',
    remediation: 'Use yaml.safe_load(data) or pass Loader=yaml.SafeLoader; python_object tags can construct arbitrary objects.',
  },
  {
    id: 'py-marshal-load', severity: 'high', confidence: 'medium', category: 'deserialization',
    languages: PY, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization'],
    pattern: String.raw`\bmarshal\.loads?\s*\(`,
    message: 'marshal deserializes data',
    remediation: 'Never unmarshal untrusted bytes; marshal is only for trusted .pyc data.',
  },
  {
    id: 'py-shelve-open', severity: 'medium', confidence: 'low', category: 'deserialization',
    languages: PY, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization'],
    pattern: String.raw`\bshelve\.open\s*\(\s*[^)]*(request|args|params|upload|filename|tmp)`,
    message: 'shelve opens a request-derived file',
    remediation: 'shelve uses pickle underneath; only open files your application created.',
  },
  {
    id: 'py-importlib-dynamic-module', severity: 'medium', confidence: 'low', category: 'deserialization',
    languages: PY, cwe: ['CWE-94'], tags: ['owasp-a03', 'code-injection'],
    pattern: String.raw`(importlib\.import_module|__import__|import_module)\s*\(\s*[^)]*(request|args|params|data\[|input\()`,
    message: 'Module name derived from request data',
    remediation: 'Map allowed names to fixed modules through a dictionary.',
  },

  // ── Java / Kotlin ────────────────────────────────────────────────────────
  {
    id: 'java-objectinputstream', severity: 'critical', confidence: 'high', category: 'deserialization',
    languages: JAVA, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization'],
    pattern: String.raw`new\s+ObjectInputStream\s*\(`,
    notContext: String.raw`(ObjectInputFilter|setObjectInputFilter|ValidatingObjectInputStream|resolveClass|resolveProxyClass)`,
    message: 'ObjectInputStream deserializes a stream',
    remediation: 'Prefer JSON or a schema-bound format; otherwise apply a strict ObjectInputFilter allow-list.',
  },
  {
    id: 'java-xmldecoder', severity: 'critical', confidence: 'high', category: 'deserialization',
    languages: JAVA, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization', 'xml'],
    pattern: String.raw`new\s+XMLDecoder\s*\(`,
    message: 'XMLDecoder parses XML',
    remediation: 'Remove XMLDecoder; it can instantiate arbitrary classes and call methods. Use a data-only XML parser.',
  },
  {
    id: 'java-xstream-unconfigured', severity: 'critical', confidence: 'medium', category: 'deserialization',
    languages: JAVA, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization'],
    pattern: String.raw`new\s+XStream\s*\(`,
    notContext: String.raw`(allowTypes|setupDefaultSecurity|addPermission|denyTypes|XStream\.setupDefaultSecurity)`,
    message: 'XStream created without a type allow-list',
    remediation: 'Call XStream.setupDefaultSecurity(xstream) and allowTypes for the expected classes only.',
  },
  {
    id: 'java-snakeyaml-default-constructor', severity: 'high', confidence: 'medium', category: 'deserialization',
    languages: JAVA, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization', 'yaml'],
    pattern: String.raw`new\s+Yaml\s*\(\s*\)|new\s+Yaml\s*\(\s*new\s+(Constructor|CustomClassLoaderConstructor)\s*\([^)]*\)\s*\)`,
    notContext: String.raw`SafeConstructor|SafeYaml`,
    message: 'SnakeYAML constructed without SafeConstructor',
    remediation: 'Use new Yaml(new SafeConstructor()) so global tags cannot instantiate arbitrary classes.',
  },
  {
    id: 'java-kryo-registration-disabled', severity: 'high', confidence: 'medium', category: 'deserialization',
    languages: JAVA, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization'],
    pattern: String.raw`setRegistrationRequired\s*\(\s*false\s*\)`,
    message: 'Kryo accepts unregistered classes',
    remediation: 'Keep registration required and register only the classes you exchange.',
  },
  {
    id: 'java-jackson-default-typing', severity: 'critical', confidence: 'high', category: 'deserialization',
    languages: JAVA, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization', 'jackson'],
    pattern: String.raw`(enableDefaultTyping|activateDefaultTyping)\s*\(|@JsonTypeInfo\s*\([^)]*use\s*=\s*JsonTypeInfo\.Id\.(CLASS|MINIMAL_CLASS)`,
    message: 'Jackson polymorphic typing from class names',
    remediation: 'Do not enable default typing on untrusted input; use explicit @JsonTypeInfo with Id.NAME and an allow-list.',
  },
  {
    id: 'java-fastjson-autotype', severity: 'critical', confidence: 'high', category: 'deserialization',
    languages: JAVA, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization', 'fastjson'],
    pattern: String.raw`setAutoTypeSupport\s*\(\s*true|autoTypeSupport\s*=\s*true|ParserConfig\.getGlobalInstance\(\)\.addAccept\s*\(\s*["']com\.|Feature\.SupportAutoType`,
    message: 'Fastjson autoType enabled broadly',
    remediation: 'Disable autoType or restrict it with an explicit, narrow accept list.',
  },

  // ── .NET ─────────────────────────────────────────────────────────────────
  {
    id: 'csharp-binaryformatter', severity: 'critical', confidence: 'high', category: 'deserialization',
    languages: CS, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization'],
    pattern: String.raw`new\s+BinaryFormatter\s*\(|BinaryFormatter\b[^;]*\.Deserialize|new\s+(LosFormatter|ObjectStateFormatter|NetDataContractSerializer)\s*\(`,
    message: 'BinaryFormatter (or equivalent) deserializes data',
    remediation: 'Use System.Text.Json or XmlSerializer with typed models; BinaryFormatter is unsafe on untrusted input.',
  },
  {
    id: 'csharp-javascriptserializer', severity: 'medium', confidence: 'medium', category: 'deserialization',
    languages: CS, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization'],
    pattern: String.raw`new\s+JavaScriptSerializer\s*\(\s*\)\s*\.Deserialize`,
    message: 'JavaScriptSerializer.Deserialize without a type restriction',
    remediation: 'Deserialize to a concrete type instead of object/JavaScriptObjectDeserializer.',
  },

  // ── PHP / Ruby / JavaScript ──────────────────────────────────────────────
  {
    id: 'php-unserialize-external', severity: 'critical', confidence: 'high', category: 'deserialization',
    languages: PHP, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization'],
    pattern: String.raw`\bunserialize\s*\(`,
    notContext: String.raw`allowed_classes["']?\s*=>\s*false|unserialize\s*\(\s*["']`,
    message: 'PHP unserialize() on external data',
    remediation: 'Pass ["allowed_classes" => false], or use json_decode; never unserialize request input.',
  },
  {
    id: 'ruby-marshal-load', severity: 'high', confidence: 'medium', category: 'deserialization',
    languages: RB, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization'],
    pattern: String.raw`Marshal\.load\s*\(`,
    message: 'Marshal.load deserializes Ruby objects',
    remediation: 'Use JSON or a safe serializer; Marshal can instantiate arbitrary objects and trigger gadget chains.',
  },
  {
    id: 'ruby-yaml-unsafe-load', severity: 'high', confidence: 'medium', category: 'deserialization',
    languages: RB, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization', 'yaml'],
    pattern: String.raw`\bYAML\.(load|load_file|unsafe_load|unsafe_load_file)\s*\(`,
    notContext: String.raw`permitted_classes|safe_load|aliases:\s*true`,
    message: 'Psych YAML.load without permitted classes',
    remediation: 'Use YAML.safe_load with an explicit permitted_classes list.',
  },
  {
    id: 'js-yaml-full-schema', severity: 'high', confidence: 'medium', category: 'deserialization',
    languages: JS, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization', 'yaml'],
    pattern: String.raw`\b(yaml|YAML|jsyaml)\.(load|loadAll|safeLoad)\s*\([^)]*(DEFAULT_FULL_SCHEMA|DEFAULT_FULL_SCHEMA|\bschema\s*:\s*[A-Za-z_]*FULL)`,
    message: 'js-yaml loaded with a schema that allows arbitrary JavaScript types',
    remediation: 'Keep the default (CORE/JSON) schema of js-yaml ≥ 4; do not enable DEFAULT_FULL_SCHEMA.',
  },
  {
    id: 'js-node-serialize-unserialize', severity: 'high', confidence: 'medium', category: 'deserialization',
    languages: JS, cwe: ['CWE-502'], tags: ['owasp-a08', 'deserialization'],
    pattern: String.raw`\b(unserialize|\.unserialize)\s*\(\s*[^)]*\)`,
    also: String.raw`require\(["']node-serialize["']\)|from\s+["']node-serialize["']`,
    message: 'node-serialize.unserialize on data',
    remediation: 'node-serialize evaluates functions from input; switch to JSON or a schema-validated format.',
  },
]
