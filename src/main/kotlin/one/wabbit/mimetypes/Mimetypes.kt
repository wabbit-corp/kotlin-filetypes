import java.util.Locale

// -------------------------
// Newtypes (IDs)
// -------------------------
@JvmInline value class MimeTypeId(val value: String)
@JvmInline value class FileTypeId(val value: String)
@JvmInline value class ExtensionId(val value: String)
@JvmInline value class KnownNameId(val value: String)
@JvmInline value class ContainerId(val value: String)
@JvmInline value class DirectoryTypeId(val value: String)
@JvmInline value class DetectorId(val value: String)

// -------------------------
// Normalization helpers
// -------------------------
object Normalization {
    fun ext(raw: String): String =
        raw.trim()
            .removePrefix(".")
            .lowercase(Locale.ROOT)

    fun fileName(raw: String): String = raw.trim()

    /**
     * For "foo.tar.gz" -> ["tar.gz", "gz"]
     * For "foo.min.js" -> ["min.js", "js"]
     * For ".gitignore" -> []  (treat as known name, not extension)
     */
    fun candidateExtensions(fileName: String, maxParts: Int = 3): List<String> {
        val n = fileName.trim()
        if (n.isEmpty()) return emptyList()
        if (n.startsWith(".") && n.count { it == '.' } == 1) return emptyList()

        val parts = n.lowercase(Locale.ROOT).split('.')
        if (parts.size <= 1) return emptyList()

        val out = ArrayList<String>(maxParts)
        val max = minOf(maxParts, parts.size - 1)
        for (i in 1..max) {
            out += parts.takeLast(i).joinToString(".")
        }
        return out
    }
}

// -------------------------
// MIME types
// -------------------------
data class MimeType(
    val id: MimeTypeId,
    val value: String,
    val aliases: Set<String> = emptySet()
)

// -------------------------
// Extensions
// -------------------------
data class FileExtension(
    val id: ExtensionId,
    val canonical: String
) {
    val segments: List<String> = canonical.split('.')

    init {
        require(canonical.isNotBlank()) { "Extension cannot be blank" }
        require(!canonical.startsWith(".")) { "Extension stored without leading dot" }
    }
}

// -------------------------
// Known file names (exact names, not paths)
// -------------------------
data class KnownFileName(
    val id: KnownNameId,
    val name: String,
    val ignoreCase: Boolean = false
)

// Hints/signatures used by detectors
@JvmInline value class HexBytes(val hex: String) {
    init {
        require(hex.isNotBlank())
        require(hex.length % 2 == 0) { "HexBytes must have even length" }
        require(hex.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
            "HexBytes must be [0-9a-fA-F]"
        }
    }

    fun toByteArray(): ByteArray {
        val out = ByteArray(hex.length / 2)
        var j = 0
        for (i in hex.indices step 2) {
            val byte = hex.substring(i, i + 2).toInt(16)
            out[j++] = byte.toByte()
        }
        return out
    }
}

sealed interface Hint {
    data class MagicBytes(val offset: Int, val bytes: HexBytes) : Hint
    data class Shebang(val interpreter: String) : Hint
    data class TextLikely(val charset: String = "utf-8") : Hint
}

// -------------------------
// File Types (semantic types)
// -------------------------
data class FileType(
    val id: FileTypeId,

    val mimeTypes: Set<MimeTypeId> = emptySet(),
    val extensions: Set<ExtensionId> = emptySet(),
    val knownNames: Set<KnownNameId> = emptySet(),

    val hints: List<Hint> = emptyList(),

    // If this file type is a container, it points at a container spec.
    val container: ContainerId? = null
)

// -------------------------
// Containers (layered)
// -------------------------
enum class ContainerLayerKind { COMPRESSION, ARCHIVE, ENVELOPE }

data class ContainerLayer(
    val kind: ContainerLayerKind,
    val fileType: FileTypeId
)

data class ContainerType(
    val id: ContainerId,

    // “This container spec belongs to which file type?”
    val fileType: FileTypeId,

    // Ordered outer -> inner, e.g. gzip then tar
    val layers: List<ContainerLayer>
) {
    init {
        require(layers.isNotEmpty()) { "ContainerType must have at least one layer" }
    }
}

// -------------------------
// Directory types
// -------------------------
enum class DirEntryKind { FILE, DIRECTORY, EITHER }

sealed interface NamePattern {
    fun matches(name: String): Boolean

    data class Exact(val value: String, val ignoreCase: Boolean = false) : NamePattern {
        override fun matches(name: String): Boolean =
            name.equals(value, ignoreCase = ignoreCase)
    }

    data class RegexPattern(val pattern: Regex) : NamePattern {
        override fun matches(name: String): Boolean = pattern.matches(name)
    }
}

data class DirEntryRequirement(
    val name: NamePattern,
    val kind: DirEntryKind
)

data class DirectorySignature(
    val requires: List<DirEntryRequirement> = emptyList()
)

data class DirectoryType(
    val id: DirectoryTypeId,
    val namePatterns: List<NamePattern> = emptyList(),
    val signature: DirectorySignature = DirectorySignature()
)

// -------------------------
// Detectors (ontology-level spec)
// Runtime detectors can reference this id.
// -------------------------
enum class DetectorKind {
    NAME, EXTENSION, MAGIC_BYTES, MIME_SNIFF, DIRECTORY_STRUCTURE, CONTENT_HEURISTIC
}

enum class EvidenceKind {
    NAME_MATCH, EXTENSION_MATCH, MAGIC_BYTES_MATCH, DIRECTORY_SIGNATURE_MATCH, MIME_MATCH, HEURISTIC_MATCH
}

data class DetectorSpec(
    val id: DetectorId,
    val kind: DetectorKind,
    val produces: Set<EvidenceKind>,
    val priority: Int = 100
)

// -------------------------
// Ontology + indexes
// -------------------------
data class Ontology(
    val mimeTypes: Map<MimeTypeId, MimeType>,
    val extensions: Map<ExtensionId, FileExtension>,
    val knownNames: Map<KnownNameId, KnownFileName>,
    val fileTypes: Map<FileTypeId, FileType>,
    val containers: Map<ContainerId, ContainerType>,
    val directoryTypes: Map<DirectoryTypeId, DirectoryType>,
    val detectors: Map<DetectorId, DetectorSpec>,

    val index: Index
) {
    data class Index(
        val fileTypesByExtension: Map<ExtensionId, Set<FileTypeId>>,
        val fileTypesByKnownName: Map<KnownNameId, Set<FileTypeId>>,
        val fileTypesByMimeType: Map<MimeTypeId, Set<FileTypeId>>
    )

    fun fileTypesForExtension(rawExt: String): Set<FileType> {
        val extId = ExtensionId(Normalization.ext(rawExt))
        val ids = index.fileTypesByExtension[extId].orEmpty()
        return ids.mapNotNull(fileTypes::get).toSet()
    }

    fun fileTypesForKnownName(rawName: String): Set<FileType> {
        val name = Normalization.fileName(rawName)
        // Known names are not always normalized to lower-case (case sensitivity matters),
        // so we do a direct scan unless you enforce a canonicalization policy.
        val matches = knownNames.values.filter { kn ->
            kn.name.equals(name, ignoreCase = kn.ignoreCase)
        }.map { it.id }.toSet()

        val ids = matches.flatMap { index.fileTypesByKnownName[it].orEmpty() }.toSet()
        return ids.mapNotNull(fileTypes::get).toSet()
    }
}

// -------------------------
// Builder DSL
// -------------------------
fun ontology(block: OntologyBuilder.() -> Unit): Ontology =
    OntologyBuilder().apply(block).build()

class OntologyBuilder {
    private val mimeTypes = linkedMapOf<MimeTypeId, MimeType>()
    private val extensions = linkedMapOf<ExtensionId, FileExtension>()
    private val knownNames = linkedMapOf<KnownNameId, KnownFileName>()
    private val fileTypes = linkedMapOf<FileTypeId, FileType>()
    private val containers = linkedMapOf<ContainerId, ContainerType>()
    private val directoryTypes = linkedMapOf<DirectoryTypeId, DirectoryType>()
    private val detectors = linkedMapOf<DetectorId, DetectorSpec>()

    fun mime(value: String, description: String? = null, aliases: Set<String> = emptySet()): MimeTypeId {
        val id = MimeTypeId(value)
        mimeTypes.putIfAbsent(id, MimeType(id, value, aliases = aliases))
        return id
    }

    fun ext(raw: String, description: String? = null): ExtensionId {
        val canon = Normalization.ext(raw)
        val id = ExtensionId(canon)
        extensions.putIfAbsent(id, FileExtension(id, canon))
        return id
    }

    fun knownName(name: String, ignoreCase: Boolean = false, description: String? = null): KnownNameId {
        val n = Normalization.fileName(name)
        val id = KnownNameId(n)
        knownNames.putIfAbsent(id, KnownFileName(id, n, ignoreCase = ignoreCase))
        return id
    }

    fun detector(
        id: String,
        kind: DetectorKind,
        produces: Set<EvidenceKind>,
        priority: Int = 100,
        description: String? = null
    ): DetectorId {
        val did = DetectorId(id)
        detectors.putIfAbsent(did, DetectorSpec(did, kind, produces, priority))
        return did
    }

    fun fileType(id: String, label: String = id, block: FileTypeBuilder.() -> Unit = {}): FileTypeId {
        val fid = FileTypeId(id)
        val b = FileTypeBuilder(this, fid, label).apply(block)
        fileTypes[fid] = b.build()
        return fid
    }

    fun directoryType(id: String, label: String = id, block: DirectoryTypeBuilder.() -> Unit = {}): DirectoryTypeId {
        val did = DirectoryTypeId(id)
        val b = DirectoryTypeBuilder(did, label).apply(block)
        directoryTypes[did] = b.build()
        return did
    }

    internal fun putContainer(container: ContainerType) {
        containers[container.id] = container
    }

    internal fun ensureMime(value: String): MimeTypeId = mime(value)
    internal fun ensureExt(raw: String): ExtensionId = ext(raw)
    internal fun ensureKnownName(name: String, ignoreCase: Boolean = false): KnownNameId = knownName(name, ignoreCase)

    fun build(): Ontology {
        val byExt = mutableMapOf<ExtensionId, MutableSet<FileTypeId>>()
        val byName = mutableMapOf<KnownNameId, MutableSet<FileTypeId>>()
        val byMime = mutableMapOf<MimeTypeId, MutableSet<FileTypeId>>()

        for ((fid, ft) in fileTypes) {
            for (e in ft.extensions) byExt.getOrPut(e) { linkedSetOf() }.add(fid)
            for (n in ft.knownNames) byName.getOrPut(n) { linkedSetOf() }.add(fid)
            for (m in ft.mimeTypes) byMime.getOrPut(m) { linkedSetOf() }.add(fid)
        }

        return Ontology(
            mimeTypes = mimeTypes.toMap(),
            extensions = extensions.toMap(),
            knownNames = knownNames.toMap(),
            fileTypes = fileTypes.toMap(),
            containers = containers.toMap(),
            directoryTypes = directoryTypes.toMap(),
            detectors = detectors.toMap(),
            index = Ontology.Index(
                fileTypesByExtension = byExt.mapValues { it.value.toSet() },
                fileTypesByKnownName = byName.mapValues { it.value.toSet() },
                fileTypesByMimeType = byMime.mapValues { it.value.toSet() }
            )
        )
    }
}

class FileTypeBuilder(
    private val parent: OntologyBuilder,
    private val id: FileTypeId,
    private val label: String
) {
    private var description: String? = null
    private val mimeTypes = linkedSetOf<MimeTypeId>()
    private val extensions = linkedSetOf<ExtensionId>()
    private val knownNames = linkedSetOf<KnownNameId>()
    private val hints = ArrayList<Hint>()
    private var container: ContainerId? = null

    fun describe(text: String) { description = text }

    fun mime(value: String) { mimeTypes += parent.ensureMime(value) }
    fun mimes(vararg values: String) { values.forEach(::mime) }

    fun ext(raw: String) { extensions += parent.ensureExt(raw) }
    fun exts(vararg raw: String) { raw.forEach(::ext) }

    fun knownName(name: String, ignoreCase: Boolean = false) {
        knownNames += parent.ensureKnownName(name, ignoreCase)
    }
    fun knownNames(vararg names: String) { names.forEach { knownName(it) } }

    fun magicHex(hex: String, offset: Int = 0) {
        hints += Hint.MagicBytes(offset, HexBytes(hex))
    }

    fun shebang(interpreter: String) {
        hints += Hint.Shebang(interpreter)
    }

    fun textLikely(charset: String = "utf-8") {
        hints += Hint.TextLikely(charset)
    }

    /**
     * Declare this file type as a container with layered structure.
     * ContainerId defaults to "container:<fileTypeId>"
     */
    fun container(label: String, block: ContainerBuilder.() -> Unit) {
        val cid = ContainerId("container:${id.value}")
        val b = ContainerBuilder(cid, label, fileType = id).apply(block)
        parent.putContainer(b.build())
        container = cid
    }

    fun build(): FileType =
        FileType(
            id = id,
            mimeTypes = mimeTypes.toSet(),
            extensions = extensions.toSet(),
            knownNames = knownNames.toSet(),
            hints = hints.toList(),
            container = container
        )
}

class ContainerBuilder(
    private val id: ContainerId,
    private val label: String,
    private val fileType: FileTypeId
) {
    private var description: String? = null
    private val layers = ArrayList<ContainerLayer>()

    fun describe(text: String) { description = text }

    fun compression(fileType: FileTypeId) { layers += ContainerLayer(ContainerLayerKind.COMPRESSION, fileType) }
    fun archive(fileType: FileTypeId) { layers += ContainerLayer(ContainerLayerKind.ARCHIVE, fileType) }
    fun envelope(fileType: FileTypeId) { layers += ContainerLayer(ContainerLayerKind.ENVELOPE, fileType) }

    fun build(): ContainerType =
        ContainerType(
            id = id,
            fileType = fileType,
            layers = layers.toList()
        )
}

class DirectoryTypeBuilder(
    private val id: DirectoryTypeId,
    private val label: String
) {
    private var description: String? = null
    private val patterns = ArrayList<NamePattern>()
    private val requires = ArrayList<DirEntryRequirement>()

    fun describe(text: String) { description = text }

    fun nameExact(value: String, ignoreCase: Boolean = false) {
        patterns += NamePattern.Exact(value, ignoreCase)
    }

    fun nameRegex(regex: Regex) {
        patterns += NamePattern.RegexPattern(regex)
    }

    fun requiresFile(name: String, ignoreCase: Boolean = false) {
        requires += DirEntryRequirement(NamePattern.Exact(name, ignoreCase), DirEntryKind.FILE)
    }

    fun requiresDir(name: String, ignoreCase: Boolean = false) {
        requires += DirEntryRequirement(NamePattern.Exact(name, ignoreCase), DirEntryKind.DIRECTORY)
    }

    fun build(): DirectoryType =
        DirectoryType(
            id = id,
            namePatterns = patterns.toList(),
            signature = DirectorySignature(requires.toList())
        )
}
