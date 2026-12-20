// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// What a PIN dialog says it is for. The heading is composed from the purpose
// of the request and the role of the PIN it concerns, so no request can raise
// a bare "PIN" window: a request without a purpose, or with one this prompter
// does not know, raises no window at all. Around the entry field the dialog
// names the key, the card and the reader, the attempts left and the last one,
// what an unblock costs, that a change is permanent, whether an activation
// switches the key on, and -- when the request allows it -- offers an explicit
// choice to keep the existing PIN.
//
// Every assertion reads text and widget state, never isVisible(): a window
// that was never shown reports false for every child, so visibility would
// assert nothing. Lines that do not apply are not built at all.
//
// The dialog cases build PromptDialog directly. The cases about which requests
// raise a window, and about the reply word of the keep choice, drive the real
// PrompterService over a private session bus (dbus-run-session), authorised
// through the test-only expected-peer override.

#include "PromptDialog.h"
#include "PrompterService.h"
#include "PrompterWire.h"

#include "org.librescrs.Prompter1_proxy.h"

#include <QApplication>
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QLabel>
#include <QLineEdit>
#include <QMetaObject>
#include <QPushButton>
#include <QTimer>

#include <sys/stat.h>
#include <unistd.h>

#include <sdbus-c++/IConnection.h>
#include <sdbus-c++/IProxy.h>
#include <sdbus-c++/Types.h>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <tuple>

using LibreLinux::Prompter::PromptDialog;
using LibreLinux::Prompter::PrompterService;
namespace wire = LibreLinux::PrompterWire;
using wire::KeyActivation;
using wire::PromptPurpose;

namespace {

PromptDialog::Options pinOptions(PromptPurpose purpose, const QString& pinKind)
{
    PromptDialog::Options o;
    o.purpose = purpose;
    o.pinKind = pinKind;
    return o;
}

QString labelText(const QWidget& root, const char* name)
{
    auto* label = root.findChild<QLabel*>(QString::fromLatin1(name));
    return label != nullptr ? label->text() : QString{};
}

bool hasLabel(const QWidget& root, const char* name)
{
    return root.findChild<QLabel*>(QString::fromLatin1(name)) != nullptr;
}

QPushButton* okButtonOf(const QWidget& root)
{
    auto* box = root.findChild<QDialogButtonBox*>();
    return box != nullptr ? box->button(QDialogButtonBox::Ok) : nullptr;
}

QLineEdit* editNamed(const QWidget& root, const char* name)
{
    return root.findChild<QLineEdit*>(QString::fromLatin1(name));
}

} // namespace

// ----- what raises a window (real bus) --------------------------------------

namespace {

constexpr const char* kServiceName = "org.librescrs.Prompter1.PurposeTest";
constexpr const char* kObjectPath = "/org/librescrs/Prompter1";
constexpr const char* kPeerEnv = "LIBRESCRS_PROMPTER_EXPECTED_PEER";

std::filesystem::path selfExe()
{
    std::error_code ec;
    auto p = std::filesystem::read_symlink("/proc/self/exe", ec);
    EXPECT_FALSE(ec) << "read /proc/self/exe failed: " << ec.message();
    return std::filesystem::weakly_canonical(p, ec);
}

off_t fdSize(int fd)
{
    struct ::stat st{};
    if (::fstat(fd, &st) != 0) {
        return -1;
    }
    return st.st_size;
}

std::string readMemfd(int fd)
{
    const off_t size = fdSize(fd);
    if (size <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(size), '\0');
    ::lseek(fd, 0, SEEK_SET);
    const auto got = ::read(fd, out.data(), out.size());
    return got == static_cast<ssize_t>(out.size()) ? out : std::string{};
}

class Prompter1Client final : public sdbus::ProxyInterfaces<org::librescrs::Prompter1_proxy>
{
public:
    Prompter1Client(sdbus::IConnection& connection, std::string service, std::string path)
        : ProxyInterfaces(connection, sdbus::ServiceName{std::move(service)}, sdbus::ObjectPath{std::move(path)})
    {
        registerProxy();
    }
    ~Prompter1Client()
    {
        unregisterProxy();
    }
    Prompter1Client(const Prompter1Client&) = delete;
    Prompter1Client& operator=(const Prompter1Client&) = delete;
};

PromptDialog* liveDialog()
{
    auto& reg = PrompterService::registryForTest();
    const auto handles = reg.handles();
    if (handles.empty()) {
        return nullptr;
    }
    const auto entry = reg.find(handles.front());
    return entry ? entry->window : nullptr;
}

template <class Pred>
bool spinUntil(Pred pred, std::chrono::milliseconds budget)
{
    const auto deadline = std::chrono::steady_clock::now() + budget;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{2});
    }
    return pred();
}

std::string purposeWord(PromptPurpose purpose)
{
    return std::string{wire::purposeToken(purpose)};
}

class PromptDialogPurposeBusTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        ::setenv(kPeerEnv, selfExe().string().c_str(), 1);
        m_serverConn = sdbus::createSessionBusConnection();
        ASSERT_NE(m_serverConn, nullptr) << "private session bus (run under dbus-run-session)";
        m_serverConn->requestName(sdbus::ServiceName{kServiceName});
        m_service = std::make_unique<PrompterService>(*m_serverConn, sdbus::ObjectPath{kObjectPath});
        m_serverConn->enterEventLoopAsync();

        m_clientConn = sdbus::createSessionBusConnection();
        m_clientConn->enterEventLoopAsync();
        m_client = std::make_unique<Prompter1Client>(*m_clientConn, kServiceName, kObjectPath);
    }

    void TearDown() override
    {
        m_client.reset();
        m_clientConn->leaveEventLoop();
        m_service.reset();
        m_serverConn->leaveEventLoop();
        static_cast<void>(PrompterService::registryForTest().takeAll());
        ::unsetenv(kPeerEnv);
    }

    // Answered without a window: the reply is "error", both fds are empty and
    // no window was ever registered.
    void expectRefusedWithoutAWindow(const std::string& kind, const std::map<std::string, sdbus::Variant>& options)
    {
        if (kind == wire::kKindChangePin) {
            auto reply = m_client->RequestSecrets(kind, options);
            EXPECT_EQ(std::get<0>(reply), "error");
            EXPECT_EQ(fdSize(std::get<1>(reply).get()), 0);
            EXPECT_EQ(fdSize(std::get<2>(reply).get()), 0);
        } else {
            auto reply = m_client->RequestSecret(kind, options);
            EXPECT_EQ(std::get<0>(reply), "error");
            EXPECT_EQ(fdSize(std::get<1>(reply).get()), 0);
        }
        EXPECT_TRUE(PrompterService::registryForTest().empty()) << "no window may be raised for " << kind;
    }

    // Run @p onDialog on the GUI thread against the live window while a worker
    // drives RequestSecrets; returns the reply.
    std::tuple<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>
    driveRequestSecrets(const std::map<std::string, sdbus::Variant>& options,
                        const std::function<void(PromptDialog*)>& onDialog)
    {
        std::tuple<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string> reply;
        std::atomic<bool> returned{false};
        std::thread driver([&] {
            reply = m_client->RequestSecrets(wire::kKindChangePin, options);
            returned.store(true);
        });
        std::thread watcher([&] {
            if (!spinUntil([] { return !PrompterService::registryForTest().empty(); }, std::chrono::seconds{10})) {
                return;
            }
            if (auto* dlg = liveDialog()) {
                QMetaObject::invokeMethod(dlg, [dlg, &onDialog]() { onDialog(dlg); }, Qt::QueuedConnection);
            }
        });

        QTimer quitPoll;
        quitPoll.setInterval(5);
        QObject::connect(&quitPoll, &QTimer::timeout, [&] {
            if (returned.load()) {
                QApplication::instance()->quit();
            }
        });
        quitPoll.start();
        QTimer::singleShot(15000, QApplication::instance(), []() { QApplication::instance()->quit(); });
        QApplication::instance()->exec();
        driver.join();
        watcher.join();
        EXPECT_TRUE(returned.load()) << "RequestSecrets never returned (test wedged)";
        return reply;
    }

    std::unique_ptr<sdbus::IConnection> m_serverConn;
    std::unique_ptr<sdbus::IConnection> m_clientConn;
    std::unique_ptr<PrompterService> m_service;
    std::unique_ptr<Prompter1Client> m_client;
};

} // namespace

TEST_F(PromptDialogPurposeBusTest, PinWithoutPurposeIsRejectedWithoutAWindow)
{
    const std::map<std::string, sdbus::Variant> noPurpose{
        {wire::kOptPromptId, sdbus::Variant{std::string{"nonce:no-purpose"}}},
        {wire::kOptPinKind, sdbus::Variant{std::string{"user"}}},
    };
    expectRefusedWithoutAWindow(wire::kKindPin, noPurpose);
    expectRefusedWithoutAWindow(wire::kKindChangePin, noPurpose);
}

TEST_F(PromptDialogPurposeBusTest, UnknownPurposeIsRejected)
{
    const auto withPurpose = [](const std::string& purpose) {
        return std::map<std::string, sdbus::Variant>{
            {wire::kOptPromptId, sdbus::Variant{std::string{"nonce:unknown-purpose"}}},
            {wire::kOptPurpose, sdbus::Variant{purpose}},
        };
    };
    expectRefusedWithoutAWindow(wire::kKindPin, withPurpose("sign_everything"));
    expectRefusedWithoutAWindow(wire::kKindChangePin, withPurpose("sign_everything"));
    // A purpose of the wrong form is no purpose of this dialog either: a
    // single field cannot take an old and a new PIN, nor a change form the
    // key's PIN alone.
    expectRefusedWithoutAWindow(wire::kKindPin, withPurpose(purposeWord(PromptPurpose::Change)));
    expectRefusedWithoutAWindow(wire::kKindChangePin, withPurpose(purposeWord(PromptPurpose::Use)));
    // A purpose of the wrong type is no purpose.
    expectRefusedWithoutAWindow(wire::kKindPin, {{wire::kOptPurpose, sdbus::Variant{std::uint32_t{0}}}});
}

TEST_F(PromptDialogPurposeBusTest, KeepChoiceRepliesOkNoNew)
{
    const std::map<std::string, sdbus::Variant> options{
        {wire::kOptPromptId, sdbus::Variant{std::string{"nonce:keep"}}},
        {wire::kOptPurpose, sdbus::Variant{purposeWord(PromptPurpose::Unblock)}},
        {wire::kOptPinKind, sdbus::Variant{std::string{"puk"}}},
        {wire::kOptTargetPinKind, sdbus::Variant{std::string{"user"}}},
        {wire::kOptNewPinOptional, sdbus::Variant{true}},
    };
    auto reply = driveRequestSecrets(options, [](PromptDialog* dlg) {
        auto* keep = dlg->findChild<QCheckBox*>(QStringLiteral("keepPinCheck"));
        QLineEdit* first = editNamed(*dlg, "currentPinEdit");
        ASSERT_NE(keep, nullptr) << "the form must offer the keep choice";
        ASSERT_NE(first, nullptr);
        first->setText(QStringLiteral("10293847"));
        keep->setChecked(true);
        ASSERT_NE(okButtonOf(*dlg), nullptr);
        okButtonOf(*dlg)->click();
    });
    EXPECT_EQ(std::get<0>(reply), std::string{wire::replyStatusToken(wire::PromptReplyStatus::OkNoNew)});
    EXPECT_EQ(readMemfd(std::get<1>(reply).get()), "10293847") << "the first secret travels as always";
    EXPECT_EQ(fdSize(std::get<2>(reply).get()), 0) << "the new PIN is empty by choice";
    EXPECT_TRUE(PrompterService::registryForTest().empty());
}

// ----- the heading ------------------------------------------------------------

TEST(PromptDialogPurpose, TitleNamesTheRoleForEachPurposeAndKind)
{
    struct Row
    {
        PromptDialog::Kind kind;
        PromptPurpose purpose;
        const char* pinKind;
        const char* targetPinKind;
        const char* title;
    };
    const Row rows[] = {
        {PromptDialog::Kind::Pin, PromptPurpose::Use, "user", "", "Enter the User PIN"},
        {PromptDialog::Kind::Pin, PromptPurpose::Use, "sign", "", "Enter the Signing PIN"},
        {PromptDialog::Kind::Pin, PromptPurpose::ActivateKey, "user", "", "Key activation: User PIN"},
        {PromptDialog::Kind::Pin, PromptPurpose::ActivateKey, "sign", "", "Key activation: Signing PIN"},
        {PromptDialog::Kind::Pin, PromptPurpose::Unblock, "puk", "user", "Unblock the User PIN"},
        {PromptDialog::Kind::Pin, PromptPurpose::Unblock, "puk", "sign", "Unblock the Signing PIN"},
        {PromptDialog::Kind::ChangePin, PromptPurpose::Change, "user", "", "Change the User PIN"},
        {PromptDialog::Kind::ChangePin, PromptPurpose::Change, "sign", "", "Change the Signing PIN"},
        {PromptDialog::Kind::ChangePin, PromptPurpose::ActivatePin, "user", "", "Activate the User PIN"},
        {PromptDialog::Kind::ChangePin, PromptPurpose::ActivatePin, "sign", "", "Activate the Signing PIN"},
        {PromptDialog::Kind::ChangePin, PromptPurpose::Unblock, "puk", "user", "Unblock the User PIN"},
        {PromptDialog::Kind::ChangePin, PromptPurpose::Unblock, "puk", "sign", "Unblock the Signing PIN"},
    };
    for (const Row& row : rows) {
        auto opts = pinOptions(row.purpose, QString::fromLatin1(row.pinKind));
        opts.targetPinKind = QString::fromLatin1(row.targetPinKind);
        PromptDialog dlg(row.kind, opts);
        EXPECT_EQ(dlg.windowTitle(), QString::fromLatin1(row.title))
            << "purpose " << wire::purposeToken(row.purpose) << ", role " << row.pinKind;
    }
}

TEST(PromptDialogPurpose, ComposedTitleWinsOverACallerTitle)
{
    auto opts = pinOptions(PromptPurpose::Use, QStringLiteral("user"));
    opts.title = QStringLiteral("Type your secret here");
    PromptDialog dlg(PromptDialog::Kind::Pin, opts);
    EXPECT_EQ(dlg.windowTitle(), QStringLiteral("Enter the User PIN")) << "a PIN dialog says what it is for";

    auto change = pinOptions(PromptPurpose::Change, QStringLiteral("sign"));
    change.title = QStringLiteral("Type your secret here");
    PromptDialog changeDlg(PromptDialog::Kind::ChangePin, change);
    EXPECT_EQ(changeDlg.windowTitle(), QStringLiteral("Change the Signing PIN"));
}

TEST(PromptDialogPurpose, UnknownKindShowsTheCardLabel)
{
    auto opts = pinOptions(PromptPurpose::Use, QStringLiteral("unknown"));
    opts.pinLabel = QStringLiteral("Card Auth Code");
    PromptDialog dlg(PromptDialog::Kind::Pin, opts);
    EXPECT_TRUE(dlg.windowTitle().contains(QStringLiteral("Card Auth Code"))) << dlg.windowTitle().toStdString();
    EXPECT_TRUE(labelText(dlg, "pinRoleLabel").contains(QStringLiteral("Card Auth Code")));

    // A known role is said in the prompter's words; the card's label is not
    // shown in its place.
    auto known = pinOptions(PromptPurpose::Use, QStringLiteral("user"));
    known.pinLabel = QStringLiteral("Card Auth Code");
    PromptDialog knownDlg(PromptDialog::Kind::Pin, known);
    EXPECT_FALSE(knownDlg.windowTitle().contains(QStringLiteral("Card Auth Code")));
    EXPECT_FALSE(labelText(knownDlg, "pinRoleLabel").contains(QStringLiteral("Card Auth Code")));

    // An unknown role with no label, or with only the agent's synthetic
    // selector for one, still names a PIN, never the selector.
    auto bare = pinOptions(PromptPurpose::Use, QStringLiteral("unknown"));
    bare.pinLabel = QStringLiteral("pin_3");
    PromptDialog bareDlg(PromptDialog::Kind::Pin, bare);
    EXPECT_EQ(bareDlg.windowTitle(), QStringLiteral("Enter the PIN"));
    EXPECT_FALSE(labelText(bareDlg, "pinRoleLabel").contains(QStringLiteral("pin_3")));
}

TEST(PromptDialogPurpose, FirstFieldIsLabelledWithItsRole)
{
    PromptDialog use(PromptDialog::Kind::Pin, pinOptions(PromptPurpose::Use, QStringLiteral("sign")));
    EXPECT_TRUE(labelText(use, "pinRoleLabel").contains(QStringLiteral("Signing PIN")));

    // The role stands after a colon or in parentheses, so no frame forces a
    // grammatical case on it.
    PromptDialog transport(PromptDialog::Kind::ChangePin,
                           pinOptions(PromptPurpose::ActivatePin, QStringLiteral("sign")));
    EXPECT_EQ(labelText(transport, "pinRoleLabel"), QStringLiteral("Asked for: issuance value (Signing PIN)"));
    bool firstFieldLabelled = false;
    for (auto* label : transport.findChildren<QLabel*>()) {
        if (label->buddy() == editNamed(transport, "currentPinEdit")) {
            EXPECT_EQ(label->text(), QStringLiteral("Issuance value (Signing PIN):"));
            firstFieldLabelled = true;
        }
    }
    EXPECT_TRUE(firstFieldLabelled);

    auto unblock = pinOptions(PromptPurpose::Unblock, QStringLiteral("puk"));
    unblock.targetPinKind = QStringLiteral("user");
    PromptDialog puk(PromptDialog::Kind::ChangePin, unblock);
    EXPECT_TRUE(labelText(puk, "pinRoleLabel").contains(QStringLiteral("PUK")))
        << "the first field of an unblock takes the PUK";
}

// ----- the lines around the field ----------------------------------------------

TEST(PromptDialogPurpose, KeyLineIsShownWhenGiven)
{
    auto opts = pinOptions(PromptPurpose::Use, QStringLiteral("user"));
    opts.keyLabel = QStringLiteral("Test Auth Key");
    PromptDialog dlg(PromptDialog::Kind::Pin, opts);
    EXPECT_TRUE(labelText(dlg, "keyLabel").contains(QStringLiteral("Test Auth Key")));
    auto* key = dlg.findChild<QLabel*>(QStringLiteral("keyLabel"));
    ASSERT_NE(key, nullptr);
    EXPECT_EQ(key->textFormat(), Qt::PlainText) << "a label read from the card renders inert";

    PromptDialog none(PromptDialog::Kind::Pin, pinOptions(PromptPurpose::Use, QStringLiteral("user")));
    EXPECT_FALSE(hasLabel(none, "keyLabel")) << "no key line without a key";
}

TEST(PromptDialogPurpose, CardLineAndReaderLineAreBothShown)
{
    auto opts = pinOptions(PromptPurpose::Use, QStringLiteral("user"));
    opts.cardLabel = QStringLiteral("Test Holder");
    opts.readerModel = QStringLiteral("Test Reader 1");
    opts.readerInterface = QStringLiteral("contact");
    PromptDialog dlg(PromptDialog::Kind::Pin, opts);
    EXPECT_TRUE(labelText(dlg, "cardLabel").contains(QStringLiteral("Test Holder")));
    EXPECT_TRUE(labelText(dlg, "readerLabel").contains(QStringLiteral("Test Reader 1")));
}

TEST(PromptDialogPurpose, RetriesAreShownAsLeftOfMax)
{
    auto opts = pinOptions(PromptPurpose::Use, QStringLiteral("user"));
    opts.retriesLeft = 2;
    opts.retriesMax = 3;
    PromptDialog dlg(PromptDialog::Kind::Pin, opts);
    EXPECT_EQ(labelText(dlg, "retriesLabel"), QStringLiteral("Attempts left: 2 of 3"));

    auto leftOnly = pinOptions(PromptPurpose::Use, QStringLiteral("user"));
    leftOnly.retriesLeft = 2;
    PromptDialog leftDlg(PromptDialog::Kind::Pin, leftOnly);
    EXPECT_EQ(labelText(leftDlg, "retriesLabel"), QStringLiteral("Attempts left: 2"));

    PromptDialog unknown(PromptDialog::Kind::Pin, pinOptions(PromptPurpose::Use, QStringLiteral("user")));
    EXPECT_FALSE(hasLabel(unknown, "retriesLabel")) << "no count is invented when the card did not say";
}

TEST(PromptDialogPurpose, LastAttemptWarningForPinPukAndTransportPin)
{
    auto pin = pinOptions(PromptPurpose::Use, QStringLiteral("user"));
    pin.retriesLeft = 1;
    pin.retriesMax = 3;
    PromptDialog pinDlg(PromptDialog::Kind::Pin, pin);

    auto puk = pinOptions(PromptPurpose::Unblock, QStringLiteral("puk"));
    puk.targetPinKind = QStringLiteral("user");
    puk.retriesLeft = 1;
    PromptDialog pukDlg(PromptDialog::Kind::Pin, puk);

    auto transport = pinOptions(PromptPurpose::ActivatePin, QStringLiteral("sign"));
    transport.retriesLeft = 1;
    PromptDialog transportDlg(PromptDialog::Kind::ChangePin, transport);

    const QString pinWarning = labelText(pinDlg, "lastAttemptLabel");
    const QString pukWarning = labelText(pukDlg, "lastAttemptLabel");
    const QString transportWarning = labelText(transportDlg, "lastAttemptLabel");
    EXPECT_TRUE(pinWarning.contains(QStringLiteral("last attempt"))) << pinWarning.toStdString();
    EXPECT_TRUE(pukWarning.contains(QStringLiteral("PUK"))) << pukWarning.toStdString();
    EXPECT_FALSE(transportWarning.isEmpty());
    EXPECT_NE(pinWarning, pukWarning) << "each of the three secrets is warned about in its own words";
    EXPECT_NE(pinWarning, transportWarning);
    EXPECT_NE(pukWarning, transportWarning);

    // The unblock warning names the first field's secret by its role, as the
    // card calls it, not by a fixed word.
    auto unknownPuk = pinOptions(PromptPurpose::Unblock, QStringLiteral("unknown"));
    unknownPuk.pinLabel = QStringLiteral("Card Reset Code");
    unknownPuk.targetPinKind = QStringLiteral("user");
    unknownPuk.retriesLeft = 1;
    PromptDialog unknownPukDlg(PromptDialog::Kind::Pin, unknownPuk);
    EXPECT_TRUE(labelText(unknownPukDlg, "lastAttemptLabel").contains(QStringLiteral("Card Reset Code")))
        << labelText(unknownPukDlg, "lastAttemptLabel").toStdString();
    EXPECT_TRUE(labelText(unknownPukDlg, "lastAttemptLabel").contains(QStringLiteral("User PIN")))
        << "the warning names the PIN it could no longer unblock";

    pin.retriesLeft = 2;
    PromptDialog notLast(PromptDialog::Kind::Pin, pin);
    EXPECT_FALSE(hasLabel(notLast, "lastAttemptLabel"));
}

TEST(PromptDialogPurpose, PermanentChangeIsStated)
{
    struct Row
    {
        PromptDialog::Kind kind;
        PromptPurpose purpose;
        bool permanent;
    };
    const Row rows[] = {
        {PromptDialog::Kind::Pin, PromptPurpose::Use, false},
        {PromptDialog::Kind::Pin, PromptPurpose::ActivateKey, true},
        {PromptDialog::Kind::Pin, PromptPurpose::Unblock, true},
        {PromptDialog::Kind::ChangePin, PromptPurpose::Change, true},
        {PromptDialog::Kind::ChangePin, PromptPurpose::ActivatePin, true},
        {PromptDialog::Kind::ChangePin, PromptPurpose::Unblock, true},
    };
    for (const Row& row : rows) {
        PromptDialog dlg(row.kind, pinOptions(row.purpose, QStringLiteral("user")));
        EXPECT_EQ(hasLabel(dlg, "permanentLabel"), row.permanent) << wire::purposeToken(row.purpose);
    }
}

TEST(PromptDialogPurpose, UnblockNamesTheTargetAndShowsTheCost)
{
    auto opts = pinOptions(PromptPurpose::Unblock, QStringLiteral("puk"));
    opts.targetPinKind = QStringLiteral("sign");
    opts.usesLeft = 5;
    opts.unblocksLeft = 2;
    PromptDialog dlg(PromptDialog::Kind::ChangePin, opts);
    EXPECT_TRUE(labelText(dlg, "unblockTargetLabel").contains(QStringLiteral("Signing PIN")));
    // Only an accepted PUK spends a use; a wrong one spends an attempt.
    EXPECT_EQ(labelText(dlg, "pukUsesLabel"),
              QStringLiteral("The PUK can be used 5 more times. Each accepted unblock uses one, even if the reset "
                             "then fails."));
    auto lastUse = opts;
    lastUse.usesLeft = 1;
    PromptDialog lastUseDlg(PromptDialog::Kind::ChangePin, lastUse);
    EXPECT_EQ(labelText(lastUseDlg, "pukUsesLabel"),
              QStringLiteral("The PUK can be used once more; an accepted unblock uses it, even if the reset then "
                             "fails."));
    // The unblocking secret is named by its role, as the card calls it.
    auto labelled = opts;
    labelled.pinKind = QStringLiteral("unknown");
    labelled.pinLabel = QStringLiteral("Card Reset Code");
    PromptDialog labelledDlg(PromptDialog::Kind::ChangePin, labelled);
    EXPECT_TRUE(labelText(labelledDlg, "pukUsesLabel").contains(QStringLiteral("Card Reset Code")));
    EXPECT_EQ(labelText(dlg, "unblocksLeftLabel"), QStringLiteral("The Signing PIN can be unblocked 2 more times."));

    // The target's own label from the card when its role is unknown.
    auto unknownTarget = pinOptions(PromptPurpose::Unblock, QStringLiteral("puk"));
    unknownTarget.targetPinKind = QStringLiteral("unknown");
    unknownTarget.targetPinLabel = QStringLiteral("Card Auth Code");
    PromptDialog unknownDlg(PromptDialog::Kind::Pin, unknownTarget);
    EXPECT_TRUE(labelText(unknownDlg, "unblockTargetLabel").contains(QStringLiteral("Card Auth Code")));
    EXPECT_FALSE(hasLabel(unknownDlg, "pukUsesLabel")) << "no cost is invented when the card did not say";
    EXPECT_FALSE(hasLabel(unknownDlg, "unblocksLeftLabel"));

    PromptDialog use(PromptDialog::Kind::Pin, pinOptions(PromptPurpose::Use, QStringLiteral("user")));
    EXPECT_FALSE(hasLabel(use, "unblockTargetLabel"));
}

TEST(PromptDialogPurpose, ResetOnlySaysThePinStaysTheSame)
{
    auto opts = pinOptions(PromptPurpose::Unblock, QStringLiteral("puk"));
    opts.targetPinKind = QStringLiteral("user");
    PromptDialog resetOnly(PromptDialog::Kind::Pin, opts);
    EXPECT_TRUE(labelText(resetOnly, "resetOnlyLabel").contains(QStringLiteral("stays the same")));

    PromptDialog withNewPin(PromptDialog::Kind::ChangePin, opts);
    EXPECT_FALSE(hasLabel(withNewPin, "resetOnlyLabel")) << "a form that sets a new PIN does not say it stays";
}

TEST(PromptDialogPurpose, OptionalNewPinHasAnExplicitKeepChoice)
{
    auto opts = pinOptions(PromptPurpose::Unblock, QStringLiteral("puk"));
    opts.targetPinKind = QStringLiteral("user");
    opts.newPinOptional = true;
    PromptDialog dlg(PromptDialog::Kind::ChangePin, opts);
    auto* keep = dlg.findChild<QCheckBox*>(QStringLiteral("keepPinCheck"));
    ASSERT_NE(keep, nullptr) << "an optional new PIN is a choice the holder makes, not an empty field";
    EXPECT_TRUE(keep->text().contains(QStringLiteral("Keep the existing User PIN"))) << keep->text().toStdString();
    EXPECT_FALSE(keep->isChecked()) << "the new PIN is asked for unless the holder chooses otherwise";

    // With the first field filled and nothing else: not acceptable until the
    // holder chooses to keep the PIN, and then acceptable.
    QLineEdit* first = editNamed(dlg, "currentPinEdit");
    ASSERT_NE(first, nullptr);
    first->setText(QStringLiteral("10293847"));
    ASSERT_NE(okButtonOf(dlg), nullptr);
    EXPECT_FALSE(okButtonOf(dlg)->isEnabled());
    keep->setChecked(true);
    EXPECT_TRUE(okButtonOf(dlg)->isEnabled());
    EXPECT_FALSE(editNamed(dlg, "newPinEdit")->isEnabled()) << "a kept PIN takes no new one";
    EXPECT_FALSE(editNamed(dlg, "confirmPinEdit")->isEnabled());
    dlg.accept();
    EXPECT_TRUE(dlg.keptCurrentPin());
    auto [primary, secondary] = dlg.takeSecretFdPair();
    ASSERT_GE(primary, 0);
    ASSERT_GE(secondary, 0);
    EXPECT_EQ(readMemfd(primary), "10293847");
    EXPECT_EQ(fdSize(secondary), 0);
    ::close(primary);
    ::close(secondary);

    // Without the option there is no choice to make, and nothing can report it.
    opts.newPinOptional = false;
    PromptDialog required(PromptDialog::Kind::ChangePin, opts);
    EXPECT_EQ(required.findChild<QCheckBox*>(QStringLiteral("keepPinCheck")), nullptr);
    EXPECT_FALSE(required.keptCurrentPin());
}

TEST(PromptDialogPurpose, ActivationSaysWhetherTheKeyIsIncluded)
{
    auto included = pinOptions(PromptPurpose::ActivatePin, QStringLiteral("sign"));
    included.keyLabel = QStringLiteral("Test Sign Key");
    included.keyActivation = KeyActivation::Included;
    PromptDialog includedDlg(PromptDialog::Kind::ChangePin, included);
    const QString on = labelText(includedDlg, "keyActivationLabel");
    EXPECT_TRUE(on.contains(QStringLiteral("Test Sign Key"))) << on.toStdString();
    EXPECT_TRUE(on.contains(QStringLiteral("also activates"))) << on.toStdString();

    auto notAvailable = included;
    notAvailable.keyActivation = KeyActivation::NotAvailable;
    PromptDialog offDlg(PromptDialog::Kind::ChangePin, notAvailable);
    const QString off = labelText(offDlg, "keyActivationLabel");
    EXPECT_TRUE(off.contains(QStringLiteral("stays inactive"))) << off.toStdString();
    EXPECT_FALSE(off.contains(QStringLiteral("cannot be activated")))
        << "the key is left as it is, which is not a statement that it never can be";

    auto unsaid = included;
    unsaid.keyActivation.reset();
    PromptDialog unsaidDlg(PromptDialog::Kind::ChangePin, unsaid);
    EXPECT_FALSE(hasLabel(unsaidDlg, "keyActivationLabel"));
}

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
