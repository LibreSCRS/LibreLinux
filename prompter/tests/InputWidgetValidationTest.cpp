// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Offscreen Qt unit tests for the credential-capture widgets. Drives the
// validator logic directly via setText() — no event dispatch, no real
// display server. ICAO 9303 sample data is recomputed in-test (the
// Python helper used to generate the expected values is recorded in the
// implementation notes).
//
// This intentionally does NOT exercise the D-Bus RequestSecret flow; an
// integration test will plug a private session bus + dbus-run-session
// once the agent-side PrompterClient lands.

#include "CanInputWidget.h"
#include "ChangePinInputWidget.h"
#include "MrzInputWidget.h"
#include "PinInputWidget.h"
#include "SecretMemfd.h"

#include <gtest/gtest.h>

#include <QAbstractSpinBox>
#include <QAccessible>
#include <QCheckBox>
#include <QLabel>
#include <QApplication>
#include <QDate>
#include <QDateEdit>
#include <QLineEdit>
#include <QSet>
#include <QSignalSpy>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cstring>
#include <string>
#include <vector>

namespace {

// One QApplication for the whole test binary — Qt forbids more than one
// per process. Constructed in main; tests look it up via instance().
QApplication* qappForTests = nullptr;

QLineEdit* firstLineEdit(QWidget* parent)
{
    return parent->findChild<QLineEdit*>();
}

std::vector<QLineEdit*> allLineEdits(QWidget* parent)
{
    // Qt6 dropped QList::toStdVector() — copy via the iterator range.
    const auto list = parent->findChildren<QLineEdit*>();
    return std::vector<QLineEdit*>(list.begin(), list.end());
}

// Read back a sealed memfd's contents into a std::string for assertion.
// Tests own the returned fd lifecycle.
std::string readMemfd(int fd)
{
    if (fd < 0) {
        return {};
    }
    const off_t size = ::lseek(fd, 0, SEEK_END);
    if (size <= 0) {
        return {};
    }
    ::lseek(fd, 0, SEEK_SET);
    std::string out(static_cast<std::size_t>(size), '\0');
    std::size_t off = 0;
    while (off < out.size()) {
        const auto n = ::read(fd, out.data() + off, out.size() - off);
        if (n <= 0) {
            break;
        }
        off += static_cast<std::size_t>(n);
    }
    return out;
}

} // namespace

// ----- SecretMemfd ----------------------------------------------------------

TEST(SecretMemfd, EmptyIsValidZeroByteFd)
{
    int fd = LibreLinux::Prompter::makeEmptySealedFd();
    ASSERT_GE(fd, 0);
    EXPECT_EQ(::lseek(fd, 0, SEEK_END), 0);
    ::close(fd);
}

TEST(SecretMemfd, RoundTripsBytesAndAppliesSeals)
{
    constexpr const char kSample[] = "012345";
    const int fd = LibreLinux::Prompter::makeSealedSecretFd({kSample, std::strlen(kSample)});
    ASSERT_GE(fd, 0);
    EXPECT_EQ(readMemfd(fd), std::string(kSample));

    const int seals = ::fcntl(fd, F_GET_SEALS);
    ASSERT_GE(seals, 0);
    EXPECT_TRUE(seals & F_SEAL_WRITE) << "F_SEAL_WRITE not applied";
    EXPECT_TRUE(seals & F_SEAL_GROW) << "F_SEAL_GROW not applied";
    EXPECT_TRUE(seals & F_SEAL_SHRINK) << "F_SEAL_SHRINK not applied";

    // Confirm the seal actually blocks further writes.
    const char extra = '!';
    const auto rc = ::write(fd, &extra, 1);
    EXPECT_LT(rc, 0) << "sealed memfd accepted a write (should EPERM)";
    ::close(fd);
}

// ----- PIN validator --------------------------------------------------------

TEST(PinInputWidget, RejectsNonDigit)
{
    LibreLinux::Prompter::PinInputWidget w(4, 8);
    QLineEdit* edit = firstLineEdit(&w);
    ASSERT_NE(edit, nullptr);
    // The validator's setMaxLength(8) prevents over-length entry; the
    // regexp validator rejects non-digits. setText() bypasses keystroke
    // filtering but hasAcceptableInput() still consults the validator.
    edit->setText(QStringLiteral("12a4"));
    EXPECT_FALSE(w.isValid()) << "non-digit input must not validate";
}

TEST(PinInputWidget, EnforcesMinLength)
{
    LibreLinux::Prompter::PinInputWidget w(4, 8);
    QLineEdit* edit = firstLineEdit(&w);
    edit->setText(QStringLiteral("123"));
    EXPECT_FALSE(w.isValid()) << "shorter than min must not validate";
    edit->setText(QStringLiteral("1234"));
    EXPECT_TRUE(w.isValid());
}

TEST(PinInputWidget, EnforcesMaxLength)
{
    LibreLinux::Prompter::PinInputWidget w(4, 8);
    QLineEdit* edit = firstLineEdit(&w);
    // QLineEdit::setMaxLength enforced by the widget; setText still
    // truncates to maxLength.
    EXPECT_EQ(edit->maxLength(), 8);
    edit->setText(QStringLiteral("12345678"));
    EXPECT_TRUE(w.isValid());
    // Direct truncation check — setText accepts whatever fits.
    edit->setText(QStringLiteral("123456789"));
    EXPECT_EQ(edit->text().size(), 8);
}

TEST(PinInputWidget, AcceptsConfiguredCustomRange)
{
    LibreLinux::Prompter::PinInputWidget w(6, 12);
    QLineEdit* edit = firstLineEdit(&w);
    EXPECT_EQ(edit->maxLength(), 12);
    edit->setText(QStringLiteral("12345"));
    EXPECT_FALSE(w.isValid());
    edit->setText(QStringLiteral("123456"));
    EXPECT_TRUE(w.isValid());
    edit->setText(QStringLiteral("123456789012"));
    EXPECT_TRUE(w.isValid());
}

TEST(PinInputWidget, CaptureWritesEnteredBytes)
{
    LibreLinux::Prompter::PinInputWidget w(4, 8);
    firstLineEdit(&w)->setText(QStringLiteral("12345678"));
    ASSERT_TRUE(w.isValid());
    const int fd = w.captureSecretFd();
    ASSERT_GE(fd, 0);
    EXPECT_EQ(readMemfd(fd), "12345678");
    ::close(fd);
}

// ----- CAN validator --------------------------------------------------------

TEST(CanInputWidget, RequiresExactlySixDigits)
{
    LibreLinux::Prompter::CanInputWidget w;
    QLineEdit* edit = firstLineEdit(&w);
    edit->setText(QStringLiteral("12345"));
    EXPECT_FALSE(w.isValid());
    edit->setText(QStringLiteral("1234567")); // QLineEdit clamps to 6
    EXPECT_EQ(edit->text().size(), 6);
    EXPECT_TRUE(w.isValid()); // first 6 chars are "123456" — valid
}

TEST(CanInputWidget, RejectsNonDigit)
{
    LibreLinux::Prompter::CanInputWidget w;
    firstLineEdit(&w)->setText(QStringLiteral("12345a"));
    EXPECT_FALSE(w.isValid());
}

TEST(CanInputWidget, AcceptsSixDigits)
{
    LibreLinux::Prompter::CanInputWidget w;
    firstLineEdit(&w)->setText(QStringLiteral("987654"));
    EXPECT_TRUE(w.isValid());
}

TEST(CanInputWidget, CaptureWritesEnteredBytes)
{
    LibreLinux::Prompter::CanInputWidget w;
    firstLineEdit(&w)->setText(QStringLiteral("987654"));
    const int fd = w.captureSecretFd();
    ASSERT_GE(fd, 0);
    EXPECT_EQ(readMemfd(fd), "987654");
    ::close(fd);
}

// ----- MRZ check-digit logic + widget validity ------------------------------

TEST(MrzCheckDigit, KnownGoodSamples)
{
    // ICAO 9303 — recomputed via the cyclic 7-3-1 weight scheme.
    EXPECT_TRUE(LibreLinux::Prompter::MrzInputWidget::checkDigitOk(QStringLiteral("L898902C<"), QChar(u'3')));
    EXPECT_TRUE(LibreLinux::Prompter::MrzInputWidget::checkDigitOk(QStringLiteral("690806"), QChar(u'1')));
    EXPECT_TRUE(LibreLinux::Prompter::MrzInputWidget::checkDigitOk(QStringLiteral("940623"), QChar(u'6')));
}

TEST(MrzCheckDigit, KnownBadSamples)
{
    // Off-by-one on each — should all fail.
    EXPECT_FALSE(LibreLinux::Prompter::MrzInputWidget::checkDigitOk(QStringLiteral("L898902C<"), QChar(u'4')));
    EXPECT_FALSE(LibreLinux::Prompter::MrzInputWidget::checkDigitOk(QStringLiteral("690806"), QChar(u'0')));
    EXPECT_FALSE(LibreLinux::Prompter::MrzInputWidget::checkDigitOk(QStringLiteral("940623"), QChar(u'5')));
}

TEST(MrzCheckDigit, NonDigitCheckCharIsAlwaysInvalid)
{
    // The check character must be a decimal digit; anything else fails.
    EXPECT_FALSE(LibreLinux::Prompter::MrzInputWidget::checkDigitOk(QStringLiteral("690806"), QChar(u'X')));
    EXPECT_FALSE(LibreLinux::Prompter::MrzInputWidget::checkDigitOk(QStringLiteral("690806"), QChar(u'<')));
}

// The ICAO 9303 Part 3 4.9 check digit (weights 7,3,1) is computed in three
// places in this workspace, and no two of them can share an implementation:
// the middleware's throws on a non-MRZ character, the agent's returns -1
// without ever materialising the secret bytes as a std::string, and this one
// walks QChar and returns a null QChar. Unifying them would cost a new
// published middleware API to save forty lines.
//
// So they are pinned to one table of golden vectors, asserted independently
// from each package. These ten are the same ten in LibreMiddleware
// (test/emrtd_crypto_test.cpp, BACTestVectors.ICAO9303CheckDigits) and
// LibreAgent (tests/MrzPayloadTest.cpp, MrzPayload.IcaoGoldenCheckDigits).
TEST(MrzCheckDigit, IcaoGoldenVectors)
{
    using W = LibreLinux::Prompter::MrzInputWidget;
    struct Vector
    {
        const char16_t* field;
        char16_t digit;
    };
    static constexpr Vector kVectors[] = {
        {u"L898902C<", u'3'}, {u"740727", u'3'},       {u"120714", u'9'},    {u"690806", u'1'}, {u"940623", u'6'},
        {u"AB1234<<<", u'1'}, {u"D23145890734", u'9'}, {u"ZE184226B", u'1'}, {u"", u'0'},       {u"<<<<<<<<<", u'0'},
    };

    for (const Vector& v : kVectors) {
        EXPECT_EQ(W::computeCheckDigit(QString::fromUtf16(v.field)), QChar(v.digit))
            << "disagrees on \"" << QString::fromUtf16(v.field).toStdString() << "\"";
    }
}

TEST(MrzCheckDigit, ComputeMatchesKnownVectors)
{
    // ICAO 9303 worked-example fields: the computed digit must be the
    // published one, and must satisfy the widget's own verifier.
    using W = LibreLinux::Prompter::MrzInputWidget;
    EXPECT_EQ(W::computeCheckDigit(QStringLiteral("L898902C<")), QChar(u'3'));
    EXPECT_EQ(W::computeCheckDigit(QStringLiteral("L898902C3")), QChar(u'6'));
    EXPECT_EQ(W::computeCheckDigit(QStringLiteral("740812")), QChar(u'2'));
    EXPECT_EQ(W::computeCheckDigit(QStringLiteral("120415")), QChar(u'9'));
    EXPECT_EQ(W::computeCheckDigit(QStringLiteral("690806")), QChar(u'1'));
    EXPECT_EQ(W::computeCheckDigit(QStringLiteral("940623")), QChar(u'6'));
    // Invalid character -> null QChar, never a digit.
    EXPECT_EQ(W::computeCheckDigit(QStringLiteral("69?806")), QChar{});
}

namespace {

// The MRZ form addresses its fields by object name: the two date entries are
// QDateEdits (whose internal line edits would make positional
// findChildren<QLineEdit*>() ambiguous).
struct MrzFields
{
    QLineEdit* doc = nullptr;
    QDateEdit* dob = nullptr;
    QDateEdit* expiry = nullptr;
};

MrzFields mrzFields(QWidget* w)
{
    return {w->findChild<QLineEdit*>(QStringLiteral("mrzDocumentNumber")),
            w->findChild<QDateEdit*>(QStringLiteral("mrzDateOfBirth")),
            w->findChild<QDateEdit*>(QStringLiteral("mrzDateOfExpiry"))};
}

} // namespace

TEST(MrzInputWidget, ValidatesFieldsWithoutCheckDigitEntry)
{
    LibreLinux::Prompter::MrzInputWidget w;
    const auto f = mrzFields(&w);
    ASSERT_NE(f.doc, nullptr);
    ASSERT_NE(f.dob, nullptr);
    ASSERT_NE(f.expiry, nullptr);

    EXPECT_FALSE(w.isValid()) << "an empty form must be invalid";

    f.doc->setText(QStringLiteral("L898902C3"));
    EXPECT_FALSE(w.isValid()) << "untouched (sentinel) dates must keep the form invalid";

    f.dob->setDate(QDate(1974, 8, 12));
    EXPECT_FALSE(w.isValid());
    f.expiry->setDate(QDate(2012, 4, 15));
    EXPECT_TRUE(w.isValid()) << "document number + two real dates are all the user must provide";

    f.doc->clear();
    EXPECT_FALSE(w.isValid()) << "the document number is mandatory";
}

TEST(MrzInputWidget, LowercaseEntryIsUppercased)
{
    LibreLinux::Prompter::MrzInputWidget w;
    const auto f = mrzFields(&w);
    ASSERT_NE(f.doc, nullptr);
    f.doc->setText(QStringLiteral("l898902c3"));
    EXPECT_EQ(f.doc->text(), QStringLiteral("L898902C3"));
}

TEST(MrzInputWidget, CaptureComputesCheckDigitsAndJoins)
{
    // The canonical payload grammar is unchanged (docNo9+cd \n YYMMDD+cd \n
    // YYMMDD+cd) — the check digits are now computed here, never typed.
    LibreLinux::Prompter::MrzInputWidget w;
    const auto f = mrzFields(&w);
    ASSERT_NE(f.doc, nullptr);
    f.doc->setText(QStringLiteral("L898902C3"));
    f.dob->setDate(QDate(1974, 8, 12));
    f.expiry->setDate(QDate(2012, 4, 15));
    const int fd = w.captureSecretFd();
    ASSERT_GE(fd, 0);
    EXPECT_EQ(readMemfd(fd), "L898902C36\n7408122\n1204159");
    ::close(fd);
}

TEST(MrzInputWidget, PadsShortDocumentNumberWithFiller)
{
    // Short document numbers are legal; the MRZ always carries them
    // '<'-padded to nine characters, with the check digit over the padded
    // field.
    LibreLinux::Prompter::MrzInputWidget w;
    const auto f = mrzFields(&w);
    ASSERT_NE(f.doc, nullptr);
    f.doc->setText(QStringLiteral("AB123"));
    f.dob->setDate(QDate(1974, 8, 12));
    f.expiry->setDate(QDate(2012, 4, 15));
    const int fd = w.captureSecretFd();
    ASSERT_GE(fd, 0);
    const std::string payload = readMemfd(fd);
    ::close(fd);
    const std::string docField = payload.substr(0, payload.find('\n'));
    ASSERT_EQ(docField.size(), 10u);
    EXPECT_EQ(docField.substr(0, 9), "AB123<<<<");
    EXPECT_TRUE(LibreLinux::Prompter::MrzInputWidget::checkDigitOk(QString::fromStdString(docField.substr(0, 9)),
                                                                   QChar::fromLatin1(docField.back())));
}

// ----- accessible names on every credential field ---------------------------

namespace {

std::vector<QWidget*> allFocusableFields(QWidget* parent)
{
    std::vector<QWidget*> out;
    // QDateEdit (a QAbstractSpinBox) owns its OWN internal QLineEdit editor as
    // a genuine child widget, and findChildren<QLineEdit*>() recurses the
    // whole tree -- so a plain scan double-counts every date field as both
    // the QDateEdit itself AND its private editor. Only that inner editor has
    // an absent QAbstractSpinBox parent as false; skip it explicitly, since it
    // carries no buddy of its own and was never meant to be an addressed
    // field.
    for (QLineEdit* e : parent->findChildren<QLineEdit*>()) {
        if (qobject_cast<QAbstractSpinBox*>(e->parentWidget()) != nullptr)
            continue;
        out.push_back(e);
    }
    for (QDateEdit* d : parent->findChildren<QDateEdit*>())
        out.push_back(d);
    return out;
}

} // namespace

// Every field a person types a credential into must announce itself. The
// QFormLayout addRow(QWidget*, QWidget*) overload does not set a buddy, so
// this reads "" unless the widget sets one explicitly (measured: show()
// changes nothing -- the accessible name comes from the buddy relation, not
// from visibility).
TEST(AccessibleNameIsSetOnEveryInputField, PinField)
{
    LibreLinux::Prompter::PinInputWidget w(4, 8);
    for (QWidget* field : allFocusableFields(&w)) {
        QAccessibleInterface* iface = QAccessible::queryAccessibleInterface(field);
        ASSERT_NE(iface, nullptr);
        EXPECT_FALSE(iface->text(QAccessible::Name).isEmpty());
    }
}

TEST(AccessibleNameIsSetOnEveryInputField, CanField)
{
    LibreLinux::Prompter::CanInputWidget w;
    for (QWidget* field : allFocusableFields(&w)) {
        QAccessibleInterface* iface = QAccessible::queryAccessibleInterface(field);
        ASSERT_NE(iface, nullptr);
        EXPECT_FALSE(iface->text(QAccessible::Name).isEmpty());
    }
}

TEST(AccessibleNameIsSetOnEveryInputField, MrzFields)
{
    LibreLinux::Prompter::MrzInputWidget w;
    for (QWidget* field : allFocusableFields(&w)) {
        QAccessibleInterface* iface = QAccessible::queryAccessibleInterface(field);
        ASSERT_NE(iface, nullptr);
        EXPECT_FALSE(iface->text(QAccessible::Name).isEmpty());
    }
}

// Three fields, and the MIDDLE one is the one that matters: three identical
// unlabelled password boxes in tab order is the actual blocker, not just
// "field 1 has no name".
TEST(AccessibleNameIsSetOnEveryInputField, ChangePinFieldsHavePairwiseDistinctNames)
{
    LibreLinux::Prompter::ChangePinInputWidget w(4, 8, 4, 8, QStringLiteral("PIN"));
    const auto fields = allFocusableFields(&w);
    ASSERT_EQ(fields.size(), 3u);
    QStringList names;
    for (QWidget* field : fields) {
        QAccessibleInterface* iface = QAccessible::queryAccessibleInterface(field);
        ASSERT_NE(iface, nullptr);
        const QString name = iface->text(QAccessible::Name);
        EXPECT_FALSE(name.isEmpty());
        names << name;
    }
    EXPECT_EQ(names.size(), QSet<QString>(names.begin(), names.end()).size())
        << "all three names must be pairwise distinct: " << qPrintable(names.join(u", "));
}

// ----- the role of each field and the keep choice ------------------------------

namespace {

off_t sizeOf(int fd)
{
    struct ::stat st{};
    return ::fstat(fd, &st) == 0 ? st.st_size : -1;
}

QLineEdit* changeField(QWidget& w, const char* name)
{
    return w.findChild<QLineEdit*>(QString::fromLatin1(name));
}

} // namespace

TEST(PinInputWidget, FieldIsNamedByTheRoleOfItsSecret)
{
    LibreLinux::Prompter::PinInputWidget puk(4, 8, QStringLiteral("PUK"));
    auto* label = puk.findChild<QLabel*>();
    ASSERT_NE(label, nullptr);
    EXPECT_EQ(label->text(), QStringLiteral("PUK:"));

    LibreLinux::Prompter::PinInputWidget generic(4, 8);
    ASSERT_NE(generic.findChild<QLabel*>(), nullptr);
    EXPECT_EQ(generic.findChild<QLabel*>()->text(), QStringLiteral("PIN:"));
}

TEST(ChangePinInputWidget, FirstFieldCarriesTheLabelItIsGiven)
{
    LibreLinux::Prompter::ChangePinInputWidget w(4, 8, 4, 8, QStringLiteral("User PIN"), QStringLiteral("PUK:"));
    auto* first = changeField(w, "currentPinEdit");
    ASSERT_NE(first, nullptr);
    bool found = false;
    for (auto* label : w.findChildren<QLabel*>()) {
        if (label->buddy() == first) {
            EXPECT_EQ(label->text(), QStringLiteral("PUK:"));
            found = true;
        }
    }
    EXPECT_TRUE(found) << "the first field must be labelled with the secret it takes";
}

TEST(ChangePinInputWidget, KeepChoiceValidatesOnTheFirstFieldAlone)
{
    LibreLinux::Prompter::ChangePinInputWidget w(4, 8, 4, 8, QStringLiteral("User PIN"), QStringLiteral("PUK:"), true);
    auto* keep = w.findChild<QCheckBox*>(QStringLiteral("keepPinCheck"));
    ASSERT_NE(keep, nullptr);
    changeField(w, "currentPinEdit")->setText(QStringLiteral("10293847"));
    EXPECT_FALSE(w.isValid()) << "a new PIN is asked for until the holder chooses to keep the existing one";
    EXPECT_FALSE(w.keepChosen());
    keep->setChecked(true);
    EXPECT_TRUE(w.keepChosen());
    EXPECT_TRUE(w.isValid());
    EXPECT_TRUE(w.confirmMatchesNew()) << "nothing to confirm when no new PIN is set";
    EXPECT_FALSE(changeField(w, "newPinEdit")->isEnabled());
    EXPECT_FALSE(changeField(w, "confirmPinEdit")->isEnabled());

    const int fd = w.captureNewSecretFd();
    ASSERT_GE(fd, 0);
    EXPECT_EQ(sizeOf(fd), 0) << "a kept PIN hands back an empty sealed secret";
    ::close(fd);

    keep->setChecked(false);
    EXPECT_FALSE(w.isValid()) << "taking the choice back asks for the new PIN again";
    EXPECT_TRUE(changeField(w, "newPinEdit")->isEnabled());
}

TEST(ChangePinInputWidget, NoKeepChoiceUnlessOffered)
{
    LibreLinux::Prompter::ChangePinInputWidget w(4, 8, 4, 8, QStringLiteral("User PIN"));
    EXPECT_EQ(w.findChild<QCheckBox*>(QStringLiteral("keepPinCheck")), nullptr);
    EXPECT_FALSE(w.keepChosen());
}

TEST(ChangePinInputWidget, NewPinIsNeverEmptyEvenWithAZeroLowerBound)
{
    // An empty new PIN is no signal: only the explicit keep choice may leave it out.
    LibreLinux::Prompter::ChangePinInputWidget w(4, 8, 0, 8, QStringLiteral("User PIN"));
    changeField(w, "currentPinEdit")->setText(QStringLiteral("1234"));
    EXPECT_FALSE(w.isValid());
    changeField(w, "newPinEdit")->setText(QStringLiteral("5678"));
    changeField(w, "confirmPinEdit")->setText(QStringLiteral("5678"));
    EXPECT_TRUE(w.isValid());
}

// ----- main -----------------------------------------------------------------

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    qappForTests = &app;
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
