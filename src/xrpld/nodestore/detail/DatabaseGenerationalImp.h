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

#ifndef RIPPLE_NODESTORE_DATABASEGENERATIONALIMP_H_INCLUDED
#define RIPPLE_NODESTORE_DATABASEGENERATIONALIMP_H_INCLUDED

#include <xrpld/nodestore/DatabaseRotating.h>

#include <xrpl/basics/ReaderPreferringSharedMutex.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>

namespace ripple {
namespace NodeStore {

/** Generational online delete: young generations plus a cold-state store.

    DatabaseRotatingImp keeps two generations, writable and archive. Before
    every rotation SHAMapStore walks the whole state tree of the new
    rotation ledger and copies every node that is still in the archive into
    the writable generation, so a state node that never changes is copied
    into a fresh generation once per online_delete interval, for as long as
    it lives. On a large ledger that rewrites the entire live state set on
    every rotation, which is most of the SSD wear online delete causes.

    This class keeps the same two young generations with the same lifetime
    rules, and adds a third, long-lived store for cold state:

      writable   receives every new object, exactly as before.
      archive    the previous writable generation; read, never written.
      cold       state that has survived a rotation. Objects are appended
                 here once, by the rotation sweep, and then left alone.

    During the rotation sweep (between beginRotationSweep() and
    endRotationSweep(), on the thread that began it) a node found in the
    archive is appended to cold instead of to writable. That covers both the
    fetches SHAMapStore makes for every visited node (duplicate=true) and the
    loads the tree walk itself makes for nodes that are not cached. A node
    found in writable or already in cold is not copied at all. Retiring the
   archive is then a wholesale unlink of its files: the transaction trees,
   ledger headers and superseded state nodes it holds die with it unread and
    uncopied. A dormant account's nodes are therefore written twice in
    total (once when created, once when promoted) instead of once per
    rotation forever.

    Ordinary reads that hit the archive still copy the object into writable,
    exactly as DatabaseRotatingImp does, so headers and transaction nodes
    that are read while SQL still names them survive the next rotation. Hits
    in cold are never copied.

    Retention is never shorter than DatabaseRotatingImp's: every node
    reachable from the rotation ledger survives the rotation, and a node in
    cold is only dropped by a compaction, which keeps the old cold store
    readable until the rotation after it (see below).

    Cold compaction. Cold only grows: a promoted node that is later
    superseded stays there as dead weight. Every sweep counts how many cold
    objects it reached, which gives the dead fraction of cold. When that
    reaches compactDeadPercent (and cold holds at least compactMinObjects),
    the next sweep copies the live nodes of cold and archive into a new cold
    store. At that rotation the new store becomes cold and the old one is
    kept, read-only, as "retiring cold" until the rotation after, when it is
    unlinked wholesale. This is the only time cold data is rewritten.

    Durability and crash recovery. Promoted objects are synced (Backend::
    syncDurable) before the generation they came from is released. Which
    store is cold (and which is retiring) is recorded in a small manifest
    file, `<prefix>.current`, replaced atomically (write, fsync, rename,
    fsync dir). Any `<prefix>.*` directory the manifest does not name is a
    leftover of an interrupted compaction and is removed on open. Every
    crash window leaves either the old or the new layout fully readable.
*/
class DatabaseGenerationalImp : public DatabaseRotating
{
public:
    /** Creates and opens a backend at the given path. */
    using BackendMaker =
        std::function<std::unique_ptr<Backend>(std::string const& path)>;

    struct Options
    {
        /** Directory that holds the cold stores and the manifest. */
        std::string directory;
        /** Name prefix of cold store directories and of the manifest. */
        std::string prefix = "rippledb-cold";
        /** Compact cold when at least this percent of it is dead; 0 never. */
        std::uint32_t compactDeadPercent = 50;
        /** ...and it holds at least this many objects. */
        std::uint64_t compactMinObjects = 1000000;
    };

    /** Counters, for logging and tests. Monotonic while open. */
    struct Stats
    {
        /** Objects appended to cold by rotation sweeps (archive -> cold). */
        std::uint64_t promoted = 0;
        /** Objects appended to a new cold store by compaction. */
        std::uint64_t compacted = 0;
        /** Archive hits copied into writable by ordinary reads. */
        std::uint64_t readPromoted = 0;
        /** Sweep visits (duplicate=true) answered with no copy. */
        std::uint64_t sweepSkipped = 0;
        /** Rotations completed. */
        std::uint64_t rotations = 0;
        /** Compactions completed. */
        std::uint64_t compactions = 0;
        /** Last completed sweep: objects promoted, and objects visited that
            are in cold state afterwards (promoted ones included). */
        std::uint64_t lastSweepPromoted = 0;
        std::uint64_t lastSweepLiveCold = 0;
        /** Dead fraction of cold after the last rotation, in percent, if
            the cold backend reports its object count. */
        std::optional<std::uint32_t> coldDeadPercent;
    };

    DatabaseGenerationalImp() = delete;
    DatabaseGenerationalImp(DatabaseGenerationalImp const&) = delete;
    DatabaseGenerationalImp&
    operator=(DatabaseGenerationalImp const&) = delete;

    DatabaseGenerationalImp(
        Scheduler& scheduler,
        int readThreads,
        std::shared_ptr<Backend> writableBackend,
        std::shared_ptr<Backend> archiveBackend,
        BackendMaker makeColdBackend,
        Options options,
        Section const& config,
        beast::Journal j);

    ~DatabaseGenerationalImp() override
    {
        stop();
    }

    /** True if `directory` holds generational cold state (a manifest). */
    static bool
    hasColdState(std::string const& directory, std::string const& prefix);

    void
    beginRotationSweep() override;

    void
    endRotationSweep() override;

    void
    rotate(
        std::unique_ptr<NodeStore::Backend>&& newBackend,
        std::function<void(
            std::string const& writableName,
            std::string const& archiveName)> const& f) override;

    std::string
    getName() const override;

    std::int32_t
    getWriteLoad() const override;

    void
    importDatabase(Database& source) override;

    bool
    isSameDB(std::uint32_t, std::uint32_t) override
    {
        return true;
    }

    void
    store(NodeObjectType type, Blob&& data, uint256 const& hash, std::uint32_t)
        override;

    void
    sync() override;

    bool
    storeLedger(std::shared_ptr<Ledger const> const& srcLedger) override;

    void
    sweep() override;

    Stats
    stats() const;

    /** Name (path) of the current cold store. */
    std::string
    coldName() const;

    /** Write accounting of the writable generation, if it keeps any. */
    std::optional<BackendWriteStats>
    writableWriteStats() const;

    /** Write accounting of the cold store, if it keeps any. */
    std::optional<BackendWriteStats>
    coldWriteStats() const;

    /** True while a compaction is being built or the old cold store is
        still retiring. */
    bool
    compactionPending() const;

private:
    BackendMaker const makeCold_;
    Options const options_;

    std::shared_ptr<Backend> writable_;
    std::shared_ptr<Backend> archive_;
    std::shared_ptr<Backend> cold_;
    // A compaction in progress: the next cold store, being filled.
    std::shared_ptr<Backend> coldNext_;
    // A compacted-away cold store, readable until the next rotation.
    std::shared_ptr<Backend> coldRetiring_;
    mutable ReaderPreferringSharedMutex mutex_;

    // The rotation sweep in progress, if any, and the thread running it.
    std::atomic<bool> sweeping_{false};
    std::atomic<std::thread::id> sweepThread_{};

    // Sweep accounting.
    std::atomic<std::uint64_t> sweepPromoted_{0};
    std::atomic<std::uint64_t> sweepLiveCold_{0};
    std::atomic<std::uint64_t> promoted_{0};
    std::atomic<std::uint64_t> compacted_{0};
    std::atomic<std::uint64_t> readPromoted_{0};
    std::atomic<std::uint64_t> sweepSkipped_{0};
    std::atomic<std::uint64_t> rotations_{0};
    std::atomic<std::uint64_t> compactions_{0};
    std::atomic<std::uint64_t> lastSweepPromoted_{0};
    std::atomic<std::uint64_t> lastSweepLiveCold_{0};
    std::atomic<std::int64_t> coldDeadPercent_{-1};

    std::string
    manifestPath() const;

    std::string
    newColdPath() const;

    void
    writeManifest(std::string const& cold, std::string const& retiring);

    std::shared_ptr<NodeObject>
    fetchNodeObject(
        uint256 const& hash,
        std::uint32_t,
        FetchReport& fetchReport,
        bool duplicate) override;

    void
    for_each(std::function<void(std::shared_ptr<NodeObject>)> f) override;
};

}  // namespace NodeStore
}  // namespace ripple

#endif
