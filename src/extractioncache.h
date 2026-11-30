#pragma once

#include <QtCore/QCryptographicHash>
#include <QtCore/QIODevice>

#include <cstdint>
#include <stdexcept>
#include <string>

namespace bn_graph_diff {

inline constexpr char kExtractionCacheMagic[] = "binja-diff-extraction-cache-v1\n";
inline constexpr qsizetype kExtractionDigestLength = 64;

inline QByteArray extractionIdentityLine(const std::string& identity)
{
	return QByteArray::fromStdString(identity).toBase64() + '\n';
}

inline QByteArray extractionPayloadDigest(const std::string& payload)
{
	return QCryptographicHash::hash(
	    QByteArrayView(payload.data(), static_cast<qsizetype>(payload.size())),
	    QCryptographicHash::Sha256).toHex();
}

// The v1 artifact is three header lines followed by the original JSON bytes.
// Read directly into the string that will own the restored extraction.
inline std::string readExtractionCache(QIODevice& file, const std::string& identity, uint64_t budget)
{
	const qint64 fileSize = file.size();
	if (fileSize < 0 || static_cast<uint64_t>(fileSize) > budget)
		throw std::runtime_error("extraction cache exceeds its size limit");
	if (file.readLine(sizeof(kExtractionCacheMagic)) != kExtractionCacheMagic)
		throw std::runtime_error("invalid extraction cache header");
	const QByteArray expectedIdentity = extractionIdentityLine(identity);
	if (file.readLine(expectedIdentity.size() + 1) != expectedIdentity)
		throw std::runtime_error("extraction cache identity mismatch");
	const QByteArray expectedDigest = file.readLine(kExtractionDigestLength + 2);
	if (expectedDigest.size() != kExtractionDigestLength + 1 || !expectedDigest.endsWith('\n'))
		throw std::runtime_error("invalid extraction cache checksum header");
	const qint64 remaining = fileSize - file.pos();
	if (remaining < 0 || static_cast<uint64_t>(remaining) > std::string{}.max_size())
		throw std::runtime_error("invalid extraction cache payload size");
	std::string payload(static_cast<size_t>(remaining), '\0');
	if ((remaining && file.read(payload.data(), remaining) != remaining)
	    || !file.atEnd() || file.size() != fileSize)
		throw std::runtime_error("extraction cache payload size changed during read");
	if (expectedDigest != extractionPayloadDigest(payload) + '\n')
		throw std::runtime_error("extraction cache payload checksum mismatch");
	return payload;
}

enum class ExtractionCacheWrite { Written, TooLarge, Failed };

// Write the small header and the caller-owned payload separately. The caller
// commits its QSaveFile only when the extraction still belongs to the view.
inline ExtractionCacheWrite writeExtractionCache(QIODevice& file, const std::string& identity,
	const std::string& payload, uint64_t budget)
{
	QByteArray header = QByteArray(kExtractionCacheMagic) + extractionIdentityLine(identity);
	const uint64_t headerBytes = header.size() + kExtractionDigestLength + 1;
	if (headerBytes > budget || payload.size() > budget - headerBytes)
		return ExtractionCacheWrite::TooLarge;
	header += extractionPayloadDigest(payload) + '\n';
	if (file.write(header) != header.size()
	    || file.write(payload.data(), static_cast<qint64>(payload.size()))
	        != static_cast<qint64>(payload.size()))
		return ExtractionCacheWrite::Failed;
	return ExtractionCacheWrite::Written;
}

} // namespace bn_graph_diff
