//------------------------------------------------------------------------------
/*
    This file is part of rippled: https://github.com/ripple/rippled
    Copyright (c) 2026 Ripple Labs Inc.

    Permission to use, copy, modify, and/or distribute this software for any
    purpose  with  or without fee is hereby granted, provided that the above
    copyright notice and this permission notice appear in all copies.

    THE  SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
    WITH  REGARD  TO  THIS  SOFTWARE  INCLUDING  ALL  IMPLIED  WARRANTIES  OF
    MERCHANTABILITY  AND  FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
    ANY  SPECIAL ,  DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
    WHATSOEVER  RESULTING  FROM  LOSS  OF USE, DATA OR PROFITS, WHETHER IN AN
    ACTION  OF  CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
    OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
*/
//==============================================================================

#include <xrpld/nodestore/detail/DatabaseGenerationalImp.h>
#include <xrpl/basics/Log.h>
#include <xrpl/basics/contract.h>

#include <boost/filesystem.hpp>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <vector>

#if !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif

namespace ripple {
namespace NodeStore {

namespace {

std::string
leafName(std::string const& path)
{
    return boost::filesystem::path(path).filename().string();
}

// Replace `path` with `contents` so that a crash leaves either the old file
// or the new one, never a mixture, and the new one is durable on return.
void
replaceFileDurably(std::string const& path, std::string const& contents)
{
    auto const tmp = path + ".tmp";
#if !defined(_WIN32)
    int const fd =
        ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        Throw<std::runtime_error>(
            "generational node store: cannot create " + tmp + ": " +
            std::strerror(errno));
    auto p = contents.data();
    auto left = contents.size();
    while (left > 0)
    {
        auto const n = ::write(fd, p, left);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            auto const err = errno;
            ::close(fd);
            Throw<std::runtime_error>(
                "generational node store: cannot write " + tmp + ": " +
                std::strerror(err));
        }
        p += n;
        left -= static_cast<std::size_t>(n);
    }
    while (::fsync(fd) != 0)
    {
        if (errno != EINTR)
        {
            auto const err = errno;
            ::close(fd);
            Throw<std::runtime_error>(
                "generational node store: cannot sync " + tmp + ": " +
                std::strerror(err));
        }
    }
    ::close(fd);
#else
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        out << contents;
        out.flush();
        if (!out)
            Throw<std::runtime_error>(
                "generational node store: cannot write " + tmp);
    }
#endif
    boost::filesystem::rename(tmp, path);
#if !defined(_WIN32)
    auto const dir = boost::filesystem::path(path).parent_path().string();
    int const dfd = ::open(dir.c_str(), O_RDONLY | O_CLOEXEC);
    if (dfd >= 0)
    {
        ::fsync(dfd);
        ::close(dfd);
    }
#endif
}

}  // namespace

DatabaseGenerationalImp::DatabaseGenerationalImp(
    Scheduler& scheduler,
    int readThreads,
    std::shared_ptr<Backend> writableBackend,
    std::shared_ptr<Backend> archiveBackend,
    BackendMaker makeColdBackend,
    Options options,
    Section const& config,
    beast::Journal j)
    : DatabaseRotating(scheduler, readThreads, config, j)
    , makeCold_(std::move(makeColdBackend))
    , options_(std::move(options))
    , writable_(std::move(writableBackend))
    , archive_(std::move(archiveBackend))
{
    namespace fs = boost::filesystem;

    if (!writable_ || !archive_ || !makeCold_ || options_.directory.empty() ||
        options_.prefix.empty())
        Throw<std::runtime_error>(
            "generational node store: incomplete configuration");

    fs::path const dir(options_.directory);
    fs::create_directories(dir);

    std::string coldName;
    std::string retiringName;
    auto const manifest = manifestPath();
    bool const haveManifest = fs::exists(manifest);
    if (haveManifest)
    {
        std::ifstream in(manifest);
        std::string line;
        while (std::getline(in, line))
        {
            if (line.rfind("cold=", 0) == 0)
                coldName = line.substr(5);
            else if (line.rfind("retiring=", 0) == 0)
                retiringName = line.substr(9);
        }
        if (coldName.empty() || leafName(coldName) != coldName ||
            leafName(retiringName) != retiringName)
            Throw<std::runtime_error>(
                "generational node store: manifest " + manifest +
                " is damaged");
        if (!fs::is_directory(dir / coldName))
            Throw<std::runtime_error>(
                "generational node store: the cold state store " +
                (dir / coldName).string() + " named by " + manifest +
                " is missing");
        if (!retiringName.empty() && !fs::is_directory(dir / retiringName))
        {
            // Only history from before the last compaction lived there
            // alone; nothing reachable from a rotation ledger did.
            JLOG(j_.warn()) << "generational node store: retiring cold store "
                            << (dir / retiringName).string()
                            << " is missing; continuing without it";
            retiringName.clear();
        }
    }
    else
    {
        coldName = leafName(newColdPath());
    }

    // Anything else carrying our prefix is a cold store from an
    // interrupted compaction (or creation) that never became current.
    std::vector<fs::path> leftovers;
    for (fs::directory_iterator it(dir); it != fs::directory_iterator(); ++it)
    {
        auto const name = it->path().filename().string();
        if (name.rfind(options_.prefix + ".", 0) != 0)
            continue;
        if (name == coldName || name == retiringName ||
            it->path() == fs::path(manifest))
            continue;
        leftovers.push_back(it->path());
    }
    for (auto const& p : leftovers)
    {
        JLOG(j_.warn()) << "generational node store: removing " << p.string()
                        << ", left behind by an interrupted operation";
        boost::system::error_code ec;
        fs::remove_all(p, ec);
    }

    cold_ = makeCold_((dir / coldName).string());
    if (!retiringName.empty())
        coldRetiring_ = makeCold_((dir / retiringName).string());
    if (!haveManifest)
        writeManifest(coldName, retiringName);

    fdRequired_ += writable_->fdRequired() + archive_->fdRequired() +
        cold_->fdRequired() * 3;

    JLOG(j_.info()) << "generational node store: writable "
                    << writable_->getName() << ", archive "
                    << archive_->getName() << ", cold " << cold_->getName()
                    << (coldRetiring_
                            ? ", retiring cold " + coldRetiring_->getName()
                            : std::string{});
}

bool
DatabaseGenerationalImp::hasColdState(
    std::string const& directory,
    std::string const& prefix)
{
    return boost::filesystem::exists(
        boost::filesystem::path(directory) / (prefix + ".current"));
}

std::string
DatabaseGenerationalImp::manifestPath() const
{
    return (boost::filesystem::path(options_.directory) /
            (options_.prefix + ".current"))
        .string();
}

std::string
DatabaseGenerationalImp::newColdPath() const
{
    namespace fs = boost::filesystem;
    for (;;)
    {
        auto p = fs::unique_path(
            fs::path(options_.directory) / (options_.prefix + ".%%%%%%%%"));
        if (!fs::exists(p))
            return p.string();
    }
}

void
DatabaseGenerationalImp::writeManifest(
    std::string const& cold,
    std::string const& retiring)
{
    std::string contents = "cold=" + cold + "\n";
    if (!retiring.empty())
        contents += "retiring=" + retiring + "\n";
    replaceFileDurably(manifestPath(), contents);
}

void
DatabaseGenerationalImp::endRotationSweep()
{
    sweeping_ = false;
}

void
DatabaseGenerationalImp::beginRotationSweep()
{
    sweepPromoted_ = 0;
    sweepLiveCold_ = 0;
    sweepThread_ = std::this_thread::get_id();
    sweeping_ = true;

    if (options_.compactDeadPercent == 0)
        return;

    std::shared_ptr<Backend> cold;
    {
        std::shared_lock const lock(mutex_);
        // A compaction already being built (an earlier sweep was abandoned)
        // carries on; one still retiring has to finish first.
        if (coldNext_ || coldRetiring_)
            return;
        cold = cold_;
    }

    auto const dead = coldDeadPercent_.load();
    if (dead < 0 ||
        dead < static_cast<std::int64_t>(options_.compactDeadPercent))
        return;
    auto const ws = cold->getWriteStats();
    if (!ws || ws->objects < options_.compactMinObjects)
        return;

    auto next = std::shared_ptr<Backend>(makeCold_(newColdPath()));
    JLOG(j_.warn()) << "generational node store: cold state is " << dead
                    << "% dead (" << ws->objects
                    << " objects); this rotation compacts it into "
                    << next->getName();
    std::unique_lock const lock(mutex_);
    coldNext_ = std::move(next);
}

void
DatabaseGenerationalImp::rotate(
    std::unique_ptr<NodeStore::Backend>&& newBackend,
    std::function<void(
        std::string const& writableName,
        std::string const& archiveName)> const& f)
{
    sweeping_ = false;

    std::shared_ptr<Backend> cold;
    std::shared_ptr<Backend> next;
    std::shared_ptr<Backend> retiring;
    std::string archiveName;
    {
        std::shared_lock const lock(mutex_);
        cold = cold_;
        next = coldNext_;
        retiring = coldRetiring_;
        archiveName = writable_->getName();
    }

    // Everything the sweep appended must be on disk before the generation
    // it was copied from is released.
    auto& target = next ? *next : *cold;
    if (!target.syncDurable())
    {
        JLOG(j_.warn()) << "generational node store: " << target.getName()
                        << " cannot sync on demand; promoted objects become "
                           "durable on its own schedule";
    }

    // Record the new layout before switching to it. A crash before this
    // point keeps the old layout, after it the new one; both are whole.
    std::string const coldName =
        leafName(next ? next->getName() : cold->getName());
    std::string const retiringName = next ? leafName(cold->getName()) : "";
    if (next || retiring)
        writeManifest(coldName, retiringName);

    std::string const newWritableName = newBackend->getName();
    std::shared_ptr<Backend> oldArchive;
    std::shared_ptr<Backend> oldRetiring;
    bool const compacted = next != nullptr;
    {
        std::unique_lock const lock(mutex_);
        oldArchive = std::move(archive_);
        archive_ = std::move(writable_);
        writable_ = std::move(newBackend);
        if (compacted)
        {
            oldRetiring = std::move(coldRetiring_);
            coldRetiring_ = std::move(cold_);
            cold_ = std::move(coldNext_);
        }
        else
        {
            oldRetiring = std::move(coldRetiring_);
        }
        cold = cold_;
    }

    // Outside the lock: readers may still hold the old generation, which
    // is unlinked wholesale when the last of them lets go.
    oldArchive->setDeletePath();
    if (oldRetiring)
        oldRetiring->setDeletePath();

    auto const promoted = sweepPromoted_.load();
    auto const liveCold = sweepLiveCold_.load();
    lastSweepPromoted_ = promoted;
    lastSweepLiveCold_ = liveCold;
    ++rotations_;
    if (compacted)
        ++compactions_;
    if (auto const ws = cold->getWriteStats(); ws && ws->objects > 0)
    {
        auto const live = std::min(ws->objects, liveCold);
        coldDeadPercent_ =
            static_cast<std::int64_t>((ws->objects - live) * 100 / ws->objects);
    }
    else
    {
        coldDeadPercent_ = -1;
    }

    JLOG(j_.info()) << "generational node store: retired " << archiveName
                    << " -> archive, promoted " << promoted
                    << " objects to cold, " << liveCold << " live cold objects"
                    << (compacted ? ", cold compacted into " + cold->getName()
                                  : std::string{});

    f(newWritableName, archiveName);
}

std::string
DatabaseGenerationalImp::getName() const
{
    std::shared_lock const lock(mutex_);
    return writable_->getName();
}

std::int32_t
DatabaseGenerationalImp::getWriteLoad() const
{
    std::shared_lock const lock(mutex_);
    return writable_->getWriteLoad();
}

void
DatabaseGenerationalImp::importDatabase(Database& source)
{
    // Imported objects are old by definition: put them where old objects
    // live, so that they are not promoted (copied again) later.
    auto const backend = [&] {
        std::shared_lock const lock(mutex_);
        return cold_;
    }();
    importInternal(*backend, source);
    backend->syncDurable();
}

bool
DatabaseGenerationalImp::storeLedger(
    std::shared_ptr<Ledger const> const& srcLedger)
{
    auto const backend = [&] {
        std::shared_lock const lock(mutex_);
        return writable_;
    }();
    return Database::storeLedger(*srcLedger, backend);
}

void
DatabaseGenerationalImp::sync()
{
    auto const backend = [&] {
        std::shared_lock const lock(mutex_);
        return writable_;
    }();
    backend->sync();
}

void
DatabaseGenerationalImp::store(
    NodeObjectType type,
    Blob&& data,
    uint256 const& hash,
    std::uint32_t)
{
    auto nObj = NodeObject::createObject(type, std::move(data), hash);
    auto const backend = [&] {
        std::shared_lock const lock(mutex_);
        return writable_;
    }();
    backend->store(nObj);
    storeStats(1, nObj->getData().size());
}

void
DatabaseGenerationalImp::sweep()
{
    // nothing to do
}

std::shared_ptr<NodeObject>
DatabaseGenerationalImp::fetchNodeObject(
    uint256 const& hash,
    std::uint32_t,
    FetchReport& fetchReport,
    bool duplicate)
{
    auto fetch = [&](std::shared_ptr<Backend> const& backend) {
        Status status;
        std::shared_ptr<NodeObject> nodeObject;
        try
        {
            status = backend->fetch(hash.data(), &nodeObject);
        }
        catch (std::exception const& e)
        {
            JLOG(j_.fatal()) << "Exception, " << e.what();
            Rethrow();
        }

        switch (status)
        {
            case ok:
            case notFound:
                break;
            case dataCorrupt:
                JLOG(j_.fatal()) << "Corrupt NodeObject #" << hash;
                break;
            default:
                JLOG(j_.warn()) << "Unknown status=" << status;
                break;
        }
        return nodeObject;
    };

    std::shared_ptr<Backend> writable, archive, cold, next, retiring;
    {
        std::shared_lock const lock(mutex_);
        writable = writable_;
        archive = archive_;
        cold = cold_;
        next = coldNext_;
        retiring = coldRetiring_;
    }

    auto const found = [&](std::shared_ptr<NodeObject> const& o) {
        fetchReport.wasFound = true;
        return o;
    };

    // Part of the rotation sweep: SHAMapStore's visit of a node
    // (duplicate) or the tree walk loading one, on the sweeping thread.
    // Anything else, including duplicate fetches outside a sweep (cache
    // freshening), is an ordinary read.
    bool const sweep = sweeping_.load(std::memory_order_acquire) &&
        sweepThread_.load() == std::this_thread::get_id();
    bool const visit = sweep && duplicate;

    auto const promote = [&](std::shared_ptr<Backend> const& target,
                             std::shared_ptr<NodeObject> const& o) {
        target->store(o);
        ++promoted_;
        ++sweepPromoted_;
        if (visit)
            ++sweepLiveCold_;
    };

    // Newest first. An object in writable or in cold stays where it is: a
    // sweep visit there costs a lookup and writes nothing.
    if (auto o = fetch(writable))
    {
        if (visit)
            ++sweepSkipped_;
        return found(o);
    }
    if (next)
    {
        if (auto o = fetch(next))
        {
            if (visit)
            {
                ++sweepSkipped_;
                ++sweepLiveCold_;
            }
            return found(o);
        }
    }
    if (auto o = fetch(cold))
    {
        if (sweep && next)
        {
            // Compaction: live cold state moves to the new cold store.
            next->store(o);
            ++compacted_;
        }
        else if (visit)
        {
            ++sweepSkipped_;
        }
        if (visit)
            ++sweepLiveCold_;
        return found(o);
    }

    // Where survivors go: the cold store, or the one replacing it.
    auto const& target = next ? next : cold;
    if (retiring)
    {
        if (auto o = fetch(retiring))
        {
            // Not expected (everything reachable from the last rotation
            // ledger was copied out of it), but never lose a live node.
            if (sweep)
                promote(target, o);
            return found(o);
        }
    }
    if (auto o = fetch(archive))
    {
        if (sweep)
        {
            // The rotation sweep: this node survives the archive. Promote
            // it, once, to cold state.
            promote(target, o);
        }
        else
        {
            // An ordinary read: keep it for as long as DatabaseRotatingImp
            // would (headers and transaction nodes included) by copying it
            // into writable, which is re-read under the lock.
            {
                std::shared_lock const lock(mutex_);
                writable = writable_;
            }
            writable->store(o);
            ++readPromoted_;
        }
        return found(o);
    }
    return nullptr;
}

void
DatabaseGenerationalImp::for_each(
    std::function<void(std::shared_ptr<NodeObject>)> f)
{
    std::vector<std::shared_ptr<Backend>> all;
    {
        std::shared_lock const lock(mutex_);
        for (auto const& b :
             {writable_, coldNext_, cold_, coldRetiring_, archive_})
            if (b)
                all.push_back(b);
    }
    for (auto const& b : all)
        b->for_each(f);
}

DatabaseGenerationalImp::Stats
DatabaseGenerationalImp::stats() const
{
    Stats s;
    s.promoted = promoted_.load();
    s.compacted = compacted_.load();
    s.readPromoted = readPromoted_.load();
    s.sweepSkipped = sweepSkipped_.load();
    s.rotations = rotations_.load();
    s.compactions = compactions_.load();
    s.lastSweepPromoted = lastSweepPromoted_.load();
    s.lastSweepLiveCold = lastSweepLiveCold_.load();
    if (auto const d = coldDeadPercent_.load(); d >= 0)
        s.coldDeadPercent = static_cast<std::uint32_t>(d);
    return s;
}

std::string
DatabaseGenerationalImp::coldName() const
{
    std::shared_lock const lock(mutex_);
    return cold_->getName();
}

std::optional<BackendWriteStats>
DatabaseGenerationalImp::writableWriteStats() const
{
    std::shared_lock const lock(mutex_);
    return writable_->getWriteStats();
}

std::optional<BackendWriteStats>
DatabaseGenerationalImp::coldWriteStats() const
{
    std::shared_lock const lock(mutex_);
    return cold_->getWriteStats();
}

bool
DatabaseGenerationalImp::compactionPending() const
{
    std::shared_lock const lock(mutex_);
    return coldNext_ || coldRetiring_;
}

}  // namespace NodeStore
}  // namespace ripple
