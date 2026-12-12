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

#include <test/nodestore/TestBase.h>
#include <test/unit_test/SuiteJournal.h>
#include <xrpld/nodestore/DummyScheduler.h>
#include <xrpld/nodestore/Manager.h>
#include <xrpld/nodestore/detail/DatabaseGenerationalImp.h>
#include <xrpl/beast/utility/temp_dir.h>
#include <boost/filesystem.hpp>
#include <fstream>
#include <set>

#if defined(__linux__) || defined(__APPLE__)

namespace ripple {
namespace NodeStore {

// Generational online delete over mmap backends: young generations that are
// unlinked wholesale, and a cold-state store that surviving objects are
// promoted into exactly once. SHAMapStore's part (the rotation sweep and the
// rotation itself) is played by the test.
class DatabaseGenerational_test : public TestBase
{
    DummyScheduler scheduler_;

    Section
    params(std::string const& path, bool young) const
    {
        Section p;
        p.set("type", "mmap");
        p.set("path", path);
        p.set("mmap_segment_mb", "1");
        p.set("mmap_initial_slots", "1024");
        if (young)
        {
            p.set("mmap_index_sync", "deferred");
        }
        else
        {
            p.set("mmap_index_sync", "commit");
            p.set("mmap_sync_interval_ms", "0");
        }
        return p;
    }

    std::unique_ptr<Backend>
    makeBackend(std::string const& path, bool young, beast::Journal j)
    {
        auto b = Manager::instance().make_Backend(
            params(path, young), megabytes(4), scheduler_, j);
        b->open();
        return b;
    }

    struct Store
    {
        explicit Store(std::string d) : dir(std::move(d))
        {
        }

        std::string dir;
        int next = 0;
        std::string writable;
        std::string archive;

        std::string
        fresh()
        {
            return (boost::filesystem::path(dir) /
                    ("rippledb." + std::to_string(next++)))
                .string();
        }
    };

    std::unique_ptr<DatabaseGenerationalImp>
    open(
        Store& s,
        beast::Journal j,
        std::uint32_t compactDeadPercent = 0,
        std::uint64_t compactMinObjects = 0)
    {
        if (s.writable.empty())
        {
            s.writable = s.fresh();
            s.archive = s.fresh();
        }
        DatabaseGenerationalImp::Options o;
        o.directory = s.dir;
        o.compactDeadPercent = compactDeadPercent;
        o.compactMinObjects = compactMinObjects;
        Section cfg;
        cfg.set("type", "mmap");
        cfg.set("path", s.dir);
        return std::make_unique<DatabaseGenerationalImp>(
            scheduler_,
            1,
            makeBackend(s.writable, true, j),
            makeBackend(s.archive, true, j),
            [this, j](std::string const& path) {
                return makeBackend(path, false, j);
            },
            std::move(o),
            cfg,
            j);
    }

    // What SHAMapStore does at a rotation: visit every live object with
    // duplicate=true, then rotate in a fresh writable generation.
    void
    rotate(
        DatabaseGenerationalImp& db,
        Store& s,
        Batch const& live,
        beast::Journal j)
    {
        db.beginRotationSweep();
        sweepOnly(db, live);
        db.endRotationSweep();
        auto const name = s.fresh();
        db.rotate(
            makeBackend(name, true, j),
            [&](std::string const& w, std::string const& a) {
                s.writable = w;
                s.archive = a;
            });
    }

    void
    sweepOnly(DatabaseGenerationalImp& db, Batch const& live)
    {
        for (auto const& o : live)
            BEAST_EXPECT(
                static_cast<Database&>(db).fetchNodeObject(
                    o->getHash(), 0, FetchType::synchronous, true) != nullptr);
    }

    std::size_t
    countFound(Database& db, Batch const& batch)
    {
        std::size_t n = 0;
        for (auto const& o : batch)
        {
            auto const got = db.fetchNodeObject(o->getHash(), 0);
            if (got && isSame(got, o))
                ++n;
        }
        return n;
    }

    static Batch
    concat(std::initializer_list<Batch const*> parts)
    {
        Batch out;
        for (auto const* p : parts)
            out.insert(out.end(), p->begin(), p->end());
        return out;
    }

    static std::uint64_t
    recordBytes(Batch const& b)
    {
        // An upper bound check is enough: records are 48 bytes of header
        // plus a compressed payload, padded to 8.
        std::uint64_t n = 0;
        for (auto const& o : b)
            n += 96 + o->getData().size();
        return n;
    }

public:
    void
    testPromotionAndRetirement()
    {
        testcase("young generations retire wholesale, survivors promoted once");
        using namespace boost::filesystem;
        test::SuiteJournal journal("DatabaseGenerational_test", *this);
        beast::temp_dir dir;
        Store s{dir.path()};

        // Long-lived state, and churn that only lives in one generation:
        // transaction trees, ledger headers, superseded state.
        auto const state = createPredictableBatch(2000, 1);
        auto const churn1 = createPredictableBatch(3000, 2);
        auto const churn2 = createPredictableBatch(3000, 3);
        auto const churn3 = createPredictableBatch(3000, 4);

        auto db = open(s, journal);
        storeBatch(*db, state);
        storeBatch(*db, churn1);
        auto const gen1 = s.writable;
        auto const firstArchive = s.archive;

        // Rotation 1: everything live is still in writable. Nothing is
        // copied; the empty initial archive is unlinked.
        rotate(*db, s, state, journal);
        BEAST_EXPECT(db->stats().lastSweepPromoted == 0);
        BEAST_EXPECT(!exists(firstArchive));
        BEAST_EXPECT(exists(gen1));
        BEAST_EXPECT(db->coldWriteStats()->objectsWritten == 0);

        storeBatch(*db, churn2);
        // Rotation 2: gen1 (state + churn1) retires. State is promoted to
        // cold; churn1 dies with the generation, never read or copied.
        rotate(*db, s, state, journal);
        BEAST_EXPECT(db->stats().lastSweepPromoted == state.size());
        BEAST_EXPECT(!exists(gen1));
        auto const cold = db->coldWriteStats();
        BEAST_EXPECT(cold && cold->objectsWritten == state.size());
        BEAST_EXPECT(cold && cold->bytesAppended <= recordBytes(state));
        BEAST_EXPECT(countFound(*db, state) == state.size());
        BEAST_EXPECT(countFound(*db, churn1) == 0);
        BEAST_EXPECT(countFound(*db, churn2) == churn2.size());

        // Rotations 3 and 4: the state is already cold. Nothing is copied
        // again, however many rotations go by.
        for (auto const* churn : {&churn3, &churn1})
        {
            storeBatch(*db, *churn);
            rotate(*db, s, state, journal);
            auto const st = db->stats();
            BEAST_EXPECT(st.lastSweepPromoted == 0);
            BEAST_EXPECT(st.lastSweepLiveCold == state.size());
            BEAST_EXPECT(db->coldWriteStats()->objectsWritten == state.size());
        }
        BEAST_EXPECT(countFound(*db, churn2) == 0);
        BEAST_EXPECT(countFound(*db, state) == state.size());
        BEAST_EXPECT(db->stats().coldDeadPercent == 0u);

        // Ordinary reads of the archive are copied into writable (so that
        // headers and transaction nodes that are read survive the next
        // rotation, as with DatabaseRotatingImp); cold reads never are.
        // churn1 was stored again in the generation that is now the
        // archive.
        auto const writableBefore = db->writableWriteStats()->objectsWritten;
        auto const readPromotedBefore = db->stats().readPromoted;
        BEAST_EXPECT(countFound(*db, state) == state.size());
        BEAST_EXPECT(
            db->writableWriteStats()->objectsWritten == writableBefore);
        BEAST_EXPECT(countFound(*db, churn1) == churn1.size());
        BEAST_EXPECT(
            db->writableWriteStats()->objectsWritten ==
            writableBefore + churn1.size());
        BEAST_EXPECT(
            db->stats().readPromoted == readPromotedBefore + churn1.size());
    }

    void
    testWriteAmplification()
    {
        testcase("write amplification vs full-window rotation");
        test::SuiteJournal journal("DatabaseGenerational_test", *this);

        // The same workload through both schemes. Each interval adds churn
        // (dies in its generation) and a little new long-lived state; the
        // existing state is all dormant.
        int const rotations = 8;
        auto const dormant = createPredictableBatch(6000, 100);
        std::vector<Batch> churn, fresh;
        for (int i = 0; i < rotations; ++i)
        {
            churn.push_back(createPredictableBatch(1500, 200 + i));
            fresh.push_back(createPredictableBatch(150, 300 + i));
        }

        // Generational.
        std::uint64_t genBytes = 0;
        std::uint64_t genObjects = 0;
        {
            beast::temp_dir dir;
            Store s{dir.path()};
            auto db = open(s, journal);
            storeBatch(*db, dormant);
            Batch live = dormant;
            for (int i = 0; i < rotations; ++i)
            {
                storeBatch(*db, churn[i]);
                storeBatch(*db, fresh[i]);
                live.insert(live.end(), fresh[i].begin(), fresh[i].end());
                auto const w = db->writableWriteStats();
                genBytes += w->bytesAppended;
                genObjects += w->objectsWritten;
                rotate(*db, s, live, journal);
            }
            // Writes still pending in the current writable generation.
            genBytes += db->writableWriteStats()->bytesAppended;
            genObjects += db->writableWriteStats()->objectsWritten;
            auto const c = db->coldWriteStats();
            genBytes += c->bytesAppended;
            genObjects += c->objectsWritten;
            // Every long-lived object reached cold exactly once, except the
            // last interval's, whose generation has not retired yet.
            BEAST_EXPECT(
                c->objectsWritten == live.size() - fresh[rotations - 1].size());
            BEAST_EXPECT(countFound(*db, live) == live.size());
        }

        // Full-window rotation, as DatabaseRotatingImp + SHAMapStore do it:
        // at every rotation each live object still in the archive is
        // copied into the writable generation, which then becomes the
        // archive.
        std::uint64_t rotBytes = 0;
        std::uint64_t rotObjects = 0;
        {
            beast::temp_dir dir;
            int n = 0;
            auto mk = [&] {
                return std::shared_ptr<Backend>(makeBackend(
                    (boost::filesystem::path(dir.path()) /
                     ("r" + std::to_string(n++)))
                        .string(),
                    true,
                    journal));
            };
            auto writable = mk();
            auto archive = mk();
            auto account = [&](Backend& b) {
                auto const w = b.getWriteStats();
                rotBytes += w->bytesAppended;
                rotObjects += w->objectsWritten;
            };
            storeBatch(*writable, dormant);
            Batch live = dormant;
            for (int i = 0; i < rotations; ++i)
            {
                storeBatch(*writable, churn[i]);
                storeBatch(*writable, fresh[i]);
                live.insert(live.end(), fresh[i].begin(), fresh[i].end());
                for (auto const& o : live)
                {
                    std::shared_ptr<NodeObject> got;
                    if (writable->fetch(o->getHash().cbegin(), &got) == ok)
                        continue;
                    if (archive->fetch(o->getHash().cbegin(), &got) == ok)
                        writable->store(got);
                }
                account(*writable);
                archive->setDeletePath();
                archive = writable;
                writable = mk();
            }
            account(*writable);
        }

        log << "write amplification over " << rotations
            << " rotations, 6000 dormant + 150 new state objects and 1500 "
               "churn objects per interval:\n"
            << "  full-window rotation: " << rotObjects << " objects, "
            << rotBytes << " bytes appended\n"
            << "  generational:         " << genObjects << " objects, "
            << genBytes << " bytes appended ("
            << (rotBytes ? (100 * genBytes / rotBytes) : 0)
            << "% of full-window)" << std::endl;
        BEAST_EXPECT(genObjects < rotObjects);
        BEAST_EXPECT(genBytes < rotBytes);
        // Full-window copies the dormant state every interval; generational
        // copies it once.
        BEAST_EXPECT(
            rotObjects - genObjects >= dormant.size() * (rotations - 2));
    }

    void
    testReopenAndInterruptedRetirement()
    {
        testcase("reopen, interrupted retirement and leftovers");
        using namespace boost::filesystem;
        test::SuiteJournal journal("DatabaseGenerational_test", *this);
        beast::temp_dir dir;
        Store s{dir.path()};

        auto const state = createPredictableBatch(1000, 11);
        auto const more = createPredictableBatch(1000, 12);
        std::string coldName;
        {
            auto db = open(s, journal);
            storeBatch(*db, state);
            rotate(*db, s, state, journal);
            storeBatch(*db, more);
            rotate(*db, s, state, journal);
            BEAST_EXPECT(db->stats().lastSweepPromoted == state.size());
            coldName = db->coldName();
        }

        // A clean reopen finds the same cold store through its manifest.
        BEAST_EXPECT(
            DatabaseGenerationalImp::hasColdState(dir.path(), "rippledb-cold"));
        {
            auto db = open(s, journal);
            BEAST_EXPECT(db->coldName() == coldName);
            BEAST_EXPECT(countFound(*db, state) == state.size());
            BEAST_EXPECT(countFound(*db, more) == more.size());
            BEAST_EXPECT(db->coldWriteStats()->objects == state.size());

            // Interrupted retirement: the sweep promotes `more` (now in
            // the archive) but the process dies before rotate().
            storeBatch(*db, createPredictableBatch(10, 13));
            rotate(*db, s, state, journal);  // more -> archive
            db->beginRotationSweep();
            sweepOnly(*db, more);
            BEAST_EXPECT(db->coldWriteStats()->objectsWritten == more.size());
            // No rotate(): the archive (still holding `more`) survives.
        }

        // A stray cold store from an interrupted compaction is removed.
        auto const stray = dir.file("rippledb-cold.deadbeef");
        create_directories(stray);
        {
            auto db = open(s, journal);
            BEAST_EXPECT(!exists(stray));
            BEAST_EXPECT(db->coldName() == coldName);
            // Nothing was lost, and the promoted copies that did make it
            // are found in cold, so the retried sweep copies nothing again.
            BEAST_EXPECT(countFound(*db, state) == state.size());
            BEAST_EXPECT(countFound(*db, more) == more.size());
            auto const coldObjects = db->coldWriteStats()->objects;
            BEAST_EXPECT(coldObjects == state.size() + more.size());
            auto const live = concat({&state, &more});
            rotate(*db, s, live, journal);
            BEAST_EXPECT(db->stats().lastSweepPromoted == 0);
            BEAST_EXPECT(db->coldWriteStats()->objects == coldObjects);
            BEAST_EXPECT(countFound(*db, live) == live.size());
        }

        // A manifest naming a missing cold store is an error, not an empty
        // store.
        remove_all(coldName);
        try
        {
            auto db = open(s, journal);
            fail("a missing cold store must not be recreated silently");
        }
        catch (std::runtime_error const&)
        {
            pass();
        }
    }

    void
    testCompaction()
    {
        testcase("cold compaction keeps the old cold store one rotation");
        using namespace boost::filesystem;
        test::SuiteJournal journal("DatabaseGenerational_test", *this);
        beast::temp_dir dir;
        Store s{dir.path()};

        auto const keep = createPredictableBatch(1000, 21);
        auto const superseded = createPredictableBatch(1500, 22);
        auto const all = concat({&keep, &superseded});

        auto db = open(s, journal, 50, 0);
        storeBatch(*db, all);
        rotate(*db, s, all, journal);
        storeBatch(*db, createPredictableBatch(10, 23));
        rotate(*db, s, all, journal);  // all -> cold
        BEAST_EXPECT(db->coldWriteStats()->objects == all.size());
        BEAST_EXPECT(!db->compactionPending());

        // `superseded` is no longer reachable: 60% of cold is dead.
        rotate(*db, s, keep, journal);
        BEAST_EXPECT(db->stats().coldDeadPercent == 60u);
        auto const oldCold = db->coldName();

        // The next sweep builds a new cold store from the live objects.
        rotate(*db, s, keep, journal);
        BEAST_EXPECT(db->stats().compactions == 1);
        BEAST_EXPECT(db->stats().compacted == keep.size());
        BEAST_EXPECT(db->coldName() != oldCold);
        BEAST_EXPECT(db->coldWriteStats()->objects == keep.size());
        BEAST_EXPECT(db->stats().coldDeadPercent == 0u);
        // The old cold store stays readable until the next rotation, so
        // ledgers in the retained window keep every node they had.
        BEAST_EXPECT(exists(oldCold));
        BEAST_EXPECT(db->compactionPending());
        BEAST_EXPECT(countFound(*db, superseded) == superseded.size());

        // Reopen in that state: the manifest names both.
        auto const newCold = db->coldName();
        db.reset();
        db = open(s, journal, 50, 0);
        BEAST_EXPECT(db->coldName() == newCold);
        BEAST_EXPECT(countFound(*db, superseded) == superseded.size());

        rotate(*db, s, keep, journal);
        BEAST_EXPECT(!exists(oldCold));
        BEAST_EXPECT(!db->compactionPending());
        BEAST_EXPECT(countFound(*db, keep) == keep.size());
        BEAST_EXPECT(countFound(*db, superseded) == 0);
        // No further compaction: cold is all live. (Counters restart with
        // the reopened store.)
        rotate(*db, s, keep, journal);
        BEAST_EXPECT(db->stats().compactions == 0);
        BEAST_EXPECT(db->stats().coldDeadPercent == 0u);

        // A compaction abandoned mid-sweep (process stops) leaves the old
        // cold store in charge; the partial new one is removed on open.
        storeBatch(*db, superseded);
        rotate(*db, s, all, journal);
        rotate(*db, s, all, journal);   // superseded -> cold
        rotate(*db, s, keep, journal);  // 60% dead again
        auto const before = db->coldName();
        db->beginRotationSweep();
        BEAST_EXPECT(db->compactionPending());
        sweepOnly(*db, Batch(keep.begin(), keep.begin() + 500));
        db.reset();
        std::size_t coldDirs = 0;
        for (directory_iterator it(dir.path()); it != directory_iterator();
             ++it)
            if (it->path().filename().string().rfind("rippledb-cold.", 0) ==
                    0 &&
                is_directory(it->path()))
                ++coldDirs;
        BEAST_EXPECT(coldDirs == 2);
        db = open(s, journal, 50, 0);
        BEAST_EXPECT(db->coldName() == before);
        BEAST_EXPECT(!db->compactionPending());
        coldDirs = 0;
        for (directory_iterator it(dir.path()); it != directory_iterator();
             ++it)
            if (it->path().filename().string().rfind("rippledb-cold.", 0) ==
                    0 &&
                is_directory(it->path()))
                ++coldDirs;
        BEAST_EXPECT(coldDirs == 1);
        BEAST_EXPECT(countFound(*db, all) == all.size());
    }

    void
    run() override
    {
        testPromotionAndRetirement();
        testWriteAmplification();
        testReopenAndInterruptedRetirement();
        testCompaction();
    }
};

BEAST_DEFINE_TESTSUITE(DatabaseGenerational, NodeStore, ripple);

}  // namespace NodeStore
}  // namespace ripple

#endif  // defined(__linux__) || defined(__APPLE__)
