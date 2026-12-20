// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Runtime proof that the Serbian prompter catalogs (Cyrillic, primary, and
// Latin) actually RESOLVE through ki18n — not merely that the .po files exist
// on disk. CMake compiles each catalog to a .mo into a private XDG data tree
// laid out like a system install (<root>/locale/<lang>/LC_MESSAGES/
// librescrs-pinentry-kde.mo) and the test's XDG_DATA_DIRS entry exposes it, so
// KLocalizedString resolves it through the standard
// QStandardPaths::GenericDataLocation lookup (stable across ki18n versions, no
// system-wide install, no version-fragile addDomainLocaleDir).
//
// CRITICAL TRAP (why this test exists): under the C / C.UTF-8 locale the C
// library's gettext — which ki18n uses to read .mo catalogs — returns the msgid
// UNTRANSLATED, so a naive catalog test would PASS as English and hide a broken
// or empty Serbian catalog. This test therefore (a) runs under a real UTF-8
// locale (LANG=en_US.UTF-8, set by the CMake test properties; CI must
// locale-gen it) and (b) asserts the CYRILLIC (non-English) result, so a
// missing/empty catalog OR a C-locale run FAILS. The wrong-domain negative
// control proves the resolution is genuinely keyed on the prompter's domain
// rather than a global always-on translation.

#include <KLocalizedString>

#include <QCoreApplication>
#include <QFile>
#include <QMap>
#include <QHash>
#include <QString>

#include <gtest/gtest.h>

#include <cstring>
#include <utility>
#include <vector>

namespace {
constexpr const char* kDomain = "librescrs-pinentry-kde";

// One catalog entry the dialog shows. `arg` is substituted when the source
// has a placeholder: ki18n marks an unsupplied one, so a raw pattern would
// fail on the marker rather than on the translation.
struct Entry
{
    const char* context;
    const char* source;
    const char* arg = nullptr;
};

QString resolve(const char* domain, const Entry& e)
{
    return e.arg ? i18ndc(domain, e.context, e.source, QString::fromUtf8(e.arg)) : i18ndc(domain, e.context, e.source);
}

// What a notice says, and the two guidance keys the card middleware emits.
const std::vector<Entry>& noticeEntries()
{
    static const std::vector<Entry> entries{
        {"@info notice: a blocked PIN only the issuer can restore",
         "This PIN is blocked. Only the card issuer can restore it."},
        {"@info notice: a blocked PIN the holder can unblock with the PUK elsewhere",
         "This PIN is blocked. It can be unblocked with the PUK, in an application that is allowed to manage PINs."},
        {"@info notice: a blocked PIN nobody can restore",
         "This PIN is blocked and cannot be restored. The card has to be replaced."},
        {"@info notice: a blocked PIN whose recovery is not known", "This PIN is blocked. Contact the card issuer."},
        {"@info notice", "This PIN has to be changed before it can be used, and it cannot be changed here."},
        {"@info notice", "This PIN still has its issuance value and cannot be set here."},
        {"@info notice", "The key on the card is not activated."},
        {"@info card guidance librescrs.pin.blocked.issuer", "Unblocking is done by the issuer."},
        {"@info card guidance librescrs.pin.keyActivation.issuer", "The signing key is activated by the issuer."},
    };
    return entries;
}

// Role names and the headings composed from purpose and role. PUK and CAN are
// left out: they read the same in every script.
const std::vector<Entry>& chromeEntries()
{
    static const std::vector<Entry> entries{
        {"@item role of a card PIN", "User PIN"},
        {"@item role of a card PIN", "Signing PIN"},
        {"@item a card PIN of unknown role, named by the card's label for it", "PIN “%1”", "PIN"},
        {"@title:window enter the PIN of the key the operation uses", "Enter the %1", "PIN"},
        {"@title:window switch the card key on with its PIN", "Key activation: %1", "PIN"},
        {"@title:window replace a PIN with a new one", "Change the %1", "PIN"},
        {"@title:window replace the issuance value of a PIN with the holder's own", "Activate the %1", "PIN"},
        {"@title:window restore a blocked PIN with the PUK", "Unblock the %1", "PIN"},
        {"@title:window notice", "%1 is blocked", "PIN"},
        {"@title:window notice", "%1 has to be changed", "PIN"},
        {"@title:window notice", "%1 is not set yet", "PIN"},
        {"@title:window notice", "Key not activated"},
        {"@info:status one attempt of the PIN is left", "This is the last attempt: a wrong %1 now blocks it.", "PIN"},
        {"@info a PIN activation that leaves the key as it is", "The key stays inactive after this step."},
        {"@info a PIN change, activation or unblock is stored on the card", "This changes the card permanently."},
    };
    return entries;
}

std::vector<Entry> allEntries()
{
    std::vector<Entry> all = noticeEntries();
    all.insert(all.end(), chromeEntries().begin(), chromeEntries().end());
    return all;
}

// The Cyrillic text with the abbreviations and the product name the catalog
// keeps in Latin letters taken out, so whatever Latin letter is left is a defect.
QString withoutKeptAbbreviations(QString text)
{
    for (const char* kept : {"LibreSCRS", "PIN", "PUK", "CAN"}) {
        text.remove(QLatin1String(kept));
    }
    return text;
}

bool hasScript(const QString& text, QChar::Script script)
{
    for (const QChar c : text) {
        if (c.script() == script) {
            return true;
        }
    }
    return false;
}

// Serbian Cyrillic to Serbian Latin, letter for letter: sr@latin must be the
// exact transliteration of sr.
QString transliterate(const QString& cyrillic)
{
    static const QHash<QChar, QString> map = [] {
        const char* pairs[][2] = {
            {"а", "a"},  {"б", "b"}, {"в", "v"}, {"г", "g"}, {"д", "d"},  {"ђ", "đ"},  {"е", "e"}, {"ж", "ž"},
            {"з", "z"},  {"и", "i"}, {"ј", "j"}, {"к", "k"}, {"л", "l"},  {"љ", "lj"}, {"м", "m"}, {"н", "n"},
            {"њ", "nj"}, {"о", "o"}, {"п", "p"}, {"р", "r"}, {"с", "s"},  {"т", "t"},  {"ћ", "ć"}, {"у", "u"},
            {"ф", "f"},  {"х", "h"}, {"ц", "c"}, {"ч", "č"}, {"џ", "dž"}, {"ш", "š"},
        };
        QHash<QChar, QString> m;
        for (const auto& p : pairs) {
            const QString lower = QString::fromUtf8(p[0]);
            const QString latin = QString::fromUtf8(p[1]);
            m.insert(lower.at(0), latin);
            // A capital digraph opens a word here ("Lj", "Nj", "Dž").
            m.insert(lower.at(0).toUpper(), latin.left(1).toUpper() + latin.mid(1));
        }
        return m;
    }();
    QString out;
    for (const QChar c : cyrillic) {
        const auto it = map.constFind(c);
        out += it == map.constEnd() ? QString(c) : *it;
    }
    return out;
}

// The entries of a compiled catalog, read from the .mo the test tree holds:
// key "context\x04msgid" (plus "\0msgid_plural"), value the translation (plural
// forms joined by '\0'). GNU .mo layout: magic, revision, count, offset of the
// original table, offset of the translation table; each table holds
// (length, offset) pairs.
QMap<QByteArray, QByteArray> readCatalog(const char* language)
{
    QMap<QByteArray, QByteArray> entries;
    QFile file(qEnvironmentVariable("XDG_DATA_HOME") + QStringLiteral("/locale/") + QString::fromUtf8(language) +
               QStringLiteral("/LC_MESSAGES/librescrs-pinentry-kde.mo"));
    if (!file.open(QIODevice::ReadOnly)) {
        return entries;
    }
    const QByteArray mo = file.readAll();
    const auto word = [&mo](qsizetype at) {
        quint32 v = 0;
        if (at >= 0 && at + 4 <= mo.size()) {
            std::memcpy(&v, mo.constData() + at, 4);
        }
        return v;
    };
    if (word(0) != 0x950412deU) {
        return entries;
    }
    const quint32 count = word(8);
    const quint32 originals = word(12);
    const quint32 translations = word(16);
    const auto string = [&mo, &word](quint32 table, quint32 index) {
        const quint32 length = word(table + index * 8);
        const quint32 offset = word(table + index * 8 + 4);
        return qsizetype(offset) + qsizetype(length) <= mo.size() ? mo.mid(offset, length) : QByteArray();
    };
    for (quint32 i = 0; i < count; ++i) {
        entries.insert(string(originals, i), string(translations, i));
    }
    return entries;
}

class CatalogLanguage
{
public:
    explicit CatalogLanguage(const char* language)
    {
        KLocalizedString::setLanguages({QString::fromUtf8(language)});
    }
    ~CatalogLanguage()
    {
        KLocalizedString::clearLanguages();
    }
    CatalogLanguage(const CatalogLanguage&) = delete;
    CatalogLanguage& operator=(const CatalogLanguage&) = delete;
};
} // namespace

TEST(PromptCatalogResolution, SerbianCyrillicResolvesForKnownStrings)
{
    const CatalogLanguage sr("sr");

    const QString canTitle = i18ndc(kDomain, "@title:window CAN entry dialog", "Enter Card Access Number");
    EXPECT_EQ(canTitle, QString::fromUtf8("Унесите број за приступ картици"))
        << "the sr catalog did not resolve — is the compiled .mo on XDG_DATA_DIRS and LANG a real UTF-8 locale?";

    // A second, distinct entry proves this is genuine catalog resolution, not a
    // single hard-coded hit.
    const QString userPin = i18ndc(kDomain, "@item role of a card PIN", "User PIN");
    EXPECT_EQ(userPin, QString::fromUtf8("PIN корисника")) << "a second sr msgstr must resolve independently";
}

TEST(PromptCatalogResolution, WrongDomainDoesNotResolveToSerbian)
{
    const CatalogLanguage sr("sr");

    // The SAME msgid+context under a domain with no catalog must fall back to
    // the English source string. If this returned Cyrillic the positive test
    // would be meaningless (a global always-on translation); asserting the
    // English fallback here proves the lookup is domain-keyed — and confirms the
    // test genuinely FAILS when pointed at a missing/wrong catalog.
    const QString viaWrongDomain =
        i18ndc("nonexistent-prompter-domain", "@title:window CAN entry dialog", "Enter Card Access Number");
    EXPECT_EQ(viaWrongDomain, QStringLiteral("Enter Card Access Number"))
        << "an unknown domain must not resolve to Serbian (domain-keyed lookup)";
}

TEST(PromptCatalogResolution, TheReaderInterfaceQualifierIsSaidInTheHoldersLanguage)
{
    // The agent sends a closed token, never prose: it has no localisation, so
    // any English it composed would arrive already written and no prompter
    // could fix it. This proves the prompter -- not the agent -- owns the words.
    const CatalogLanguage sr("sr");

    const QString contactless =
        i18ndc(kDomain, "@info which physical slot of a reader a prompt belongs to", "contactless");
    EXPECT_EQ(contactless, QString::fromUtf8("бесконтактни"))
        << "the interface qualifier resolved to the English fallback under a Serbian locale";

    const QString reader = i18ndc(kDomain, "@info which reader is asking for the credential", "Reader: %1",
                                  QStringLiteral("OMNIKEY 5422"));
    EXPECT_EQ(reader, QString::fromUtf8("Читач: OMNIKEY 5422"));

    const QString details = i18ndc(kDomain, "@action:button reveal the reader's full system name", "Reader details");
    EXPECT_EQ(details, QString::fromUtf8("Подаци о читачу"));
}

TEST(PromptCatalogResolution, NoticeSentencesReadAsWrittenInCyrillic)
{
    const CatalogLanguage sr("sr");

    // The holder reads these and acts on them, so the words are pinned, not
    // merely "translated".
    const char* expected[] = {
        "Овај PIN је блокиран. Може да га обнови само издавалац картице.",
        "Овај PIN је блокиран. Може да се одблокира PUK-ом, у апликацији којој је дозвољено да управља PIN-овима.",
        "Овај PIN је блокиран и не може се обновити. Картица мора да се замени.",
        "Овај PIN је блокиран. Обратите се издаваоцу картице.",
        "Овај PIN мора да се промени пре употребе, а овде се не може променити.",
        "Овај PIN још има вредност са издавања и овде се не може поставити.",
        "Кључ на картици није активиран.",
        "Одблокирање обавља издавалац.",
        "Кључ за потпис активира издавалац.",
    };
    const auto& entries = noticeEntries();
    ASSERT_EQ(entries.size(), std::size(expected));
    for (std::size_t i = 0; i < entries.size(); ++i) {
        EXPECT_EQ(resolve(kDomain, entries[i]), QString::fromUtf8(expected[i])) << entries[i].source;
    }
}

TEST(PromptCatalogResolution, CyrillicCatalogTranslatesTheDialogAndKeepsToItsScript)
{
    const CatalogLanguage sr("sr");

    for (const Entry& e : allEntries()) {
        const QString text = resolve(kDomain, e);
        const QString source =
            e.arg ? QString::fromUtf8(e.source).arg(QString::fromUtf8(e.arg)) : QString::fromUtf8(e.source);
        EXPECT_NE(text, source) << "untranslated in sr: " << e.source;
        EXPECT_FALSE(hasScript(withoutKeptAbbreviations(text), QChar::Script_Latin))
            << "a Latin letter in the Cyrillic catalog: " << text.toStdString();
    }
}

TEST(PromptCatalogResolution, LatinCatalogIsTheTransliterationOfTheCyrillic)
{
    // Every entry of the compiled catalogs, not a chosen few: a string added to
    // one catalog and forgotten, or written differently, in the other fails here.
    const QMap<QByteArray, QByteArray> cyrillic = readCatalog("sr");
    const QMap<QByteArray, QByteArray> latin = readCatalog("sr@latin");
    ASSERT_GT(cyrillic.size(), 1) << "no compiled sr catalog under XDG_DATA_HOME";
    EXPECT_EQ(cyrillic.keys(), latin.keys()) << "the two catalogs translate different entries";

    for (auto it = cyrillic.constBegin(); it != cyrillic.constEnd(); ++it) {
        if (it.key().isEmpty()) {
            continue; // the header entry
        }
        const QString sr = QString::fromUtf8(it.value());
        const QString srLatin = QString::fromUtf8(latin.value(it.key()));
        EXPECT_FALSE(hasScript(withoutKeptAbbreviations(sr), QChar::Script_Latin))
            << "a Latin letter in the Cyrillic catalog: " << sr.toStdString();
        EXPECT_FALSE(hasScript(srLatin, QChar::Script_Cyrillic))
            << "a Cyrillic letter in the Latin catalog: " << srLatin.toStdString();
        EXPECT_EQ(srLatin, transliterate(sr)) << it.key().toStdString();
    }
}

TEST(PromptCatalogResolution, EachPluralFormOfACountIsTheRightOne)
{
    // Serbian has three plural forms: 1 (and 21, 31, ...), 2-4, and the rest.
    struct Plural
    {
        const char* context;
        const char* singular;
        const char* plural;
        const char* role;
        const char* forms[3];
    };
    const Plural plurals[] = {
        {"@info remaining unblocks of the PIN",
         "The %2 can be unblocked %1 more time.",
         "The %2 can be unblocked %1 more times.",
         "PIN",
         {"PIN може да се одблокира још %1 пут.", "PIN може да се одблокира још %1 пута.",
          "PIN може да се одблокира још %1 пута."}},
        {"@info remaining uses of the unblocking secret, and what spends one",
         "The %2 can be used once more; an accepted unblock uses it, even if the reset then fails.",
         "The %2 can be used %1 more times. Each accepted unblock uses one, even if the reset then fails.",
         "PUK",
         {"PUK може да се употреби још %1 пут. Свако прихваћено одблокирање троши по једну употребу, чак и ако "
          "ресетовање затим не успе.",
          "PUK може да се употреби још %1 пута. Свако прихваћено одблокирање троши по једну употребу, чак и ако "
          "ресетовање затим не успе.",
          "PUK може да се употреби још %1 пута. Свако прихваћено одблокирање троши по једну употребу, чак и ако "
          "ресетовање затим не успе."}},
    };
    const std::pair<int, int> countsAndForms[] = {{1, 0}, {3, 1}, {5, 2}, {21, 0}};

    for (const Plural& p : plurals) {
        for (const auto& [n, form] : countsAndForms) {
            const QString expected = QString::fromUtf8(p.forms[form]).arg(n);
            QString cyrillic;
            {
                const CatalogLanguage sr("sr");
                cyrillic = i18ndcp(kDomain, p.context, p.singular, p.plural, n, QString::fromUtf8(p.role));
            }
            EXPECT_EQ(cyrillic, expected) << p.singular << " n=" << n;

            const CatalogLanguage srLatin("sr@latin");
            const QString latin = i18ndcp(kDomain, p.context, p.singular, p.plural, n, QString::fromUtf8(p.role));
            EXPECT_FALSE(hasScript(latin, QChar::Script_Cyrillic))
                << "a Cyrillic letter in the Latin catalog: " << latin.toStdString();
            EXPECT_EQ(latin, transliterate(expected)) << p.singular << " n=" << n;
        }
    }
}

int main(int argc, char** argv)
{
    // KLocalizedString resolves catalog paths against a running QCoreApplication;
    // without one the sr catalog is never consulted.
    QCoreApplication app(argc, argv);
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
