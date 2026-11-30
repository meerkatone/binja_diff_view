#include "diskcache.h"
#include "extractioncache.h"
#include "filedigest.h"
#include <QtCore/QBuffer>
#include <QtCore/QSaveFile>
#include <QtCore/QTemporaryDir>
#include <QtCore/QThread>
#include <cstdlib>
#include <cstdio>

using namespace bn_graph_diff;
#define check(value) do { if (!(value)) { \
	std::fprintf(stderr, "disk cache check failed at line %d: %s\n", __LINE__, #value); \
	std::abort(); } } while (false)

static void checkExtractionCache(const QDir& root)
{
	const std::string identity = R"({"path":"/example/sample.bndb"})";
	const std::string payload = "[\"" + std::string(1024 * 1024, 'x') + "\"]";
	const QByteArray legacyPayload = QByteArray::fromStdString(payload);
	const QByteArray legacy = QByteArray("binja-diff-extraction-cache-v1\n")
	    + QByteArray::fromStdString(identity).toBase64() + '\n'
	    + QCryptographicHash::hash(legacyPayload, QCryptographicHash::Sha256).toHex() + '\n'
	    + legacyPayload;
	const uint64_t budget = legacy.size();
	QBuffer written;
	check(written.open(QIODevice::WriteOnly));
	check(writeExtractionCache(written, identity, payload, budget - 1) == ExtractionCacheWrite::TooLarge);
	check(written.data().isEmpty());

	const QString path = root.filePath("sample.cache");
	QSaveFile saved(path);
	check(saved.open(QIODevice::WriteOnly));
	check(writeExtractionCache(saved, identity, payload, budget) == ExtractionCacheWrite::Written);
	check(saved.commit());
	QFile file(path);
	check(file.open(QIODevice::ReadOnly));
	check(file.readAll() == legacy);
	check(file.seek(0));
	check(readExtractionCache(file, identity, budget) == payload);

	QBuffer input;
	input.setData(legacy);
	check(input.open(QIODevice::ReadOnly));
	check(readExtractionCache(input, identity, budget) == payload);
	input.close();

	auto rejects = [&](const QByteArray& bytes, const std::string& requestedIdentity, uint64_t limit) {
		input.setData(bytes);
		check(input.open(QIODevice::ReadOnly));
		bool refused = false;
		try { readExtractionCache(input, requestedIdentity, limit); }
		catch (const std::runtime_error&) { refused = true; }
		check(refused);
		input.close();
	};
	rejects(legacy, "different identity", budget);
	rejects(legacy, identity, budget - 1);
	rejects(legacy.chopped(1), identity, budget);
	rejects(legacy.chopped(legacyPayload.size() + 3), identity, budget);
	QByteArray corrupted = legacy;
	corrupted[corrupted.size() - 2] = 'y';
	rejects(corrupted, identity, budget);
}

int main()
{
	QTemporaryDir temporary;
	check(temporary.isValid());
	QDir root(temporary.path());
	checkExtractionCache(root);
	QString identityFixture = root.filePath("identity.bin");
	{
		QFile file(identityFixture);
		check(file.open(QIODevice::WriteOnly));
		check(file.write("before", 6) == 6);
		file.close();
	}
	QFileInfo before(identityFixture);
	auto beforeDigest = sha256File(before);
	check(beforeDigest.has_value());
	{
		QFile file(identityFixture);
		check(file.open(QIODevice::WriteOnly));
		check(file.write("after!", 6) == 6);
		check(file.flush());
		check(file.setFileTime(before.lastModified(), QFileDevice::FileModificationTime));
		file.close();
	}
	QFileInfo after(identityFixture);
	check(before.size() == after.size());
	check(before.lastModified() == after.lastModified());
	check(sha256File(after) != beforeDigest);

	// The memo hashes once per unchanged file and owner, rehashes after a
	// same-size, same-mtime replacement, and never shares entries across owners.
	int hashes = 0;
	FileDigestMemo memo([&hashes](const QFileInfo& info) { ++hashes; return sha256File(info); });
	check(memo.digest(1, QFileInfo(identityFixture)) == sha256File(after));
	check(memo.digest(1, QFileInfo(identityFixture)) == sha256File(after));
	check(hashes == 1);
	check(memo.digest(2, QFileInfo(identityFixture)) == sha256File(after));
	check(hashes == 2);
	QThread::msleep(20);
	{
		QFile file(identityFixture);
		check(file.open(QIODevice::WriteOnly));
		check(file.write("again!", 6) == 6);
		check(file.flush());
		check(file.setFileTime(before.lastModified(), QFileDevice::FileModificationTime));
		file.close();
	}
	QFileInfo replaced(identityFixture);
	check(replaced.size() == before.size() && replaced.lastModified() == before.lastModified());
	// The change stamp differs even though size and modification time match.
	check(fileChangeStamp(identityFixture).has_value());
	check(memo.digest(1, replaced) == sha256File(replaced));
	check(hashes == 3);
	check(memo.digest(1, replaced) == sha256File(replaced));
	check(hashes == 3);
	check(root.mkpath("matches") && root.mkpath("extractions") && root.mkpath("manifests"));
	auto write = [&](QString name, int size, qint64 time) {
		QString path = root.filePath(name);
		QFile file(path);
		check(file.open(QIODevice::WriteOnly));
		check(file.write(QByteArray(size, 'x')) == size);
		// Flush buffered bytes before setting fixture age; close() would otherwise
		// overwrite that timestamp and make the expected eviction order unstable.
		check(file.flush());
		check(file.setFileTime(QDateTime::fromMSecsSinceEpoch(time), QFileDevice::FileModificationTime));
		file.close();
		check(QFileInfo(path).lastModified().toMSecsSinceEpoch() == time);
		return path;
	};
	auto name = [](int number, const char* suffix) {
		return QString("%1").arg(number, 64, 16, QChar('0')) + suffix;
	};
	QString oldest = write("matches/" + name(1, ".json"), 40, 1000);
	QString middle = write("extractions/" + name(2, ".cache"), 40, 2000);
	QString newest = write("matches/" + name(3, ".json"), 40, 3000);
	QString oversized = write("matches/" + name(8, ".json"), 100, 5000);
	QString exportFile = write("matches/report.json", 100, 0);
	QString pending = write("matches/" + name(4, ".tmp"), 100, 0);
	QString manifest = write("manifests/" + name(5, ".json"), 100, 0);
	QString link = root.filePath("extractions/" + name(6, ".cache"));
	check(QFile::link(exportFile, link));
	auto retained = trimDiskCache(root.path(), 80);
	check(retained.bytes == 80 && retained.entries == 2 && retained.removed == 2);
	check(!QFile::exists(oversized));
	check(!QFile::exists(oldest) && QFile::exists(middle) && QFile::exists(newest));
	check(QFile::exists(exportFile) && QFile::exists(pending) && QFile::exists(manifest));
	check(QFileInfo(link).isSymLink());
	// A successful read promotes an older artifact above the newer one.
	QFile read(middle);
	check(read.open(QIODevice::ReadOnly));
	touchDiskCacheArtifact(read);
	read.close();
	retained = trimDiskCache(root.path(), 80, 1);
	check(retained.entries == 1 && QFile::exists(middle) && !QFile::exists(newest));
	retained = trimDiskCache(root.path(), 0);
	check(retained.bytes == 0 && retained.entries == 0 && !QFile::exists(middle));
	// Trimming never follows a cache-kind directory symlink.
	check(root.rename("matches", "saved-matches"));
	check(QFile::link(root.filePath("saved-matches"), root.filePath("matches")));
	QString hidden = write("saved-matches/" + name(7, ".json"), 100, 0);
	trimDiskCache(root.path(), 0);
	check(QFile::exists(hidden));
	return 0;
}
