// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The notice: a PromptDialog of its own kind that asks for nothing. It says
// one sentence per kind (and, for a blocked PIN, per way of recovering it),
// the card's guidance when it has any, and the same key, card, reader and
// requester lines as every other window. It answers once: "ok" when the holder
// confirms it, "cancelled" when the agent dismisses it by its prompt id,
// "timeout" when its own deadline closes it, and "error" -- with no window --
// for a kind this prompter does not know.
//
// Dialog cases build PromptDialog directly; service cases go through
// PrompterService::showNoticeForTest, the path ShowNotice takes past the
// caller gate. Text and state are asserted, never isVisible().

#include "PromptDialog.h"
#include "InputWidgetBase.h"
#include "PrompterService.h"
#include "PrompterWire.h"

#include <QApplication>
#include <QCoreApplication>
#include <QDialogButtonBox>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTest>

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <thread>

using LibreLinux::Prompter::InputWidgetBase;
using LibreLinux::Prompter::PromptDialog;
using LibreLinux::Prompter::PrompterService;
namespace wire = LibreLinux::PrompterWire;
using wire::NoticeKind;

namespace {

PromptDialog::Options noticeOptions(NoticeKind kind, const QString& recovery = {})
{
    PromptDialog::Options o;
    o.noticeKind = kind;
    o.pinKind = QStringLiteral("user");
    o.recovery = recovery;
    return o;
}

QString labelText(const QWidget& root, const char* name)
{
    auto* label = root.findChild<QLabel*>(QString::fromLatin1(name));
    return label != nullptr ? label->text() : QString{};
}

QString noticeSentence(const PromptDialog::Options& opts)
{
    PromptDialog dlg(PromptDialog::Kind::Notice, opts);
    return labelText(dlg, "noticeLabel");
}

template <class Pred>
bool pumpUntil(Pred pred, std::chrono::milliseconds budget)
{
    const auto deadline = std::chrono::steady_clock::now() + budget;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        std::this_thread::sleep_for(std::chrono::milliseconds{2});
    }
    QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
    return pred();
}

PromptDialog* windowNamed(const std::string& promptId)
{
    auto& registry = PrompterService::registryForTest();
    const auto handle = registry.findByPromptId(promptId);
    if (!handle) {
        return nullptr;
    }
    const auto entry = registry.find(*handle);
    return entry ? entry->window : nullptr;
}

std::map<std::string, sdbus::Variant> serviceOptions(const char* promptId)
{
    return {{wire::kOptPromptId, sdbus::Variant{std::string{promptId}}},
            {wire::kOptPinKind, sdbus::Variant{std::string{"user"}}},
            {wire::kOptRecovery, sdbus::Variant{std::string{"issuerProcess"}}}};
}

class PromptDialogNoticeServiceTest : public ::testing::Test
{
protected:
    void TearDown() override
    {
        static_cast<void>(PrompterService::registryForTest().takeAll());
    }
};

} // namespace

// ----- one sentence per kind ----------------------------------------------------

TEST(PromptDialogNotice, PinBlockedWithIssuerRecovery)
{
    EXPECT_EQ(noticeSentence(noticeOptions(NoticeKind::PinBlocked, QStringLiteral("issuerProcess"))),
              QStringLiteral("This PIN is blocked. Only the card issuer can restore it."));
}

TEST(PromptDialogNotice, PinBlockedWithNoRecovery)
{
    EXPECT_EQ(noticeSentence(noticeOptions(NoticeKind::PinBlocked, QStringLiteral("none"))),
              QStringLiteral("This PIN is blocked and cannot be restored. The card has to be replaced."));
}

TEST(PromptDialogNotice, PinBlockedWithPukRecovery)
{
    EXPECT_EQ(noticeSentence(noticeOptions(NoticeKind::PinBlocked, QStringLiteral("holderViaPuk"))),
              QStringLiteral(
                  "This PIN is blocked. It can be unblocked with the PUK, in an application that is allowed to manage "
                  "PINs."));
}

TEST(PromptDialogNotice, PinBlockedWithUnknownRecovery)
{
    const QString expected = QStringLiteral("This PIN is blocked. Contact the card issuer.");
    EXPECT_EQ(noticeSentence(noticeOptions(NoticeKind::PinBlocked, QStringLiteral("unknown"))), expected);
    EXPECT_EQ(noticeSentence(noticeOptions(NoticeKind::PinBlocked)), expected) << "absent is not known";
    EXPECT_EQ(noticeSentence(noticeOptions(NoticeKind::PinBlocked, QStringLiteral("someFutureWay"))), expected)
        << "a way this build does not know is not known either";
}

TEST(PromptDialogNotice, PinNeedsChange)
{
    const QString expected =
        QStringLiteral("This PIN has to be changed before it can be used, and it cannot be changed here.");
    EXPECT_EQ(noticeSentence(noticeOptions(NoticeKind::PinNeedsChange)), expected);
    // Recovery belongs to the blocked-PIN notice alone.
    EXPECT_EQ(noticeSentence(noticeOptions(NoticeKind::PinNeedsChange, QStringLiteral("none"))), expected);
}

TEST(PromptDialogNotice, PinTransport)
{
    const QString expected = QStringLiteral("This PIN still has its issuance value and cannot be set here.");
    EXPECT_EQ(noticeSentence(noticeOptions(NoticeKind::PinTransport)), expected);
    EXPECT_EQ(noticeSentence(noticeOptions(NoticeKind::PinTransport, QStringLiteral("none"))), expected);
}

TEST(PromptDialogNotice, KeyNotActive)
{
    const QString expected = QStringLiteral("The key on the card is not activated.");
    EXPECT_EQ(noticeSentence(noticeOptions(NoticeKind::KeyNotActive)), expected);
    EXPECT_EQ(noticeSentence(noticeOptions(NoticeKind::KeyNotActive, QStringLiteral("none"))), expected);
}

// ----- the card's guidance ------------------------------------------------------

TEST(PromptDialogNotice, KnownGuidanceKeyIsTranslated)
{
    auto opts = noticeOptions(NoticeKind::PinBlocked, QStringLiteral("issuerProcess"));
    opts.guidanceKey = QStringLiteral("librescrs.pin.blocked.issuer");
    opts.guidanceFallback = QStringLiteral("Fallback text that must not show");
    PromptDialog dlg(PromptDialog::Kind::Notice, opts);
    EXPECT_EQ(labelText(dlg, "guidanceLabel"), QStringLiteral("Unblocking is done by the issuer."))
        << "a key this prompter knows is said from its catalog, not from the card's English";

    auto activation = noticeOptions(NoticeKind::KeyNotActive);
    activation.guidanceKey = QStringLiteral("librescrs.pin.keyActivation.issuer");
    activation.guidanceFallback = QStringLiteral("Fallback text that must not show");
    PromptDialog activationDlg(PromptDialog::Kind::Notice, activation);
    EXPECT_EQ(labelText(activationDlg, "guidanceLabel"), QStringLiteral("The signing key is activated by the issuer."));
}

TEST(PromptDialogNotice, UnknownGuidanceKeyShowsTheFallback)
{
    auto opts = noticeOptions(NoticeKind::PinBlocked);
    opts.guidanceKey = QStringLiteral("librescrs.pin.someFutureGuidance");
    opts.guidanceFallback = QStringLiteral("Ask at the <b>office</b>.");
    PromptDialog dlg(PromptDialog::Kind::Notice, opts);
    EXPECT_EQ(labelText(dlg, "guidanceLabel"), QStringLiteral("Ask at the <b>office</b>."));
    auto* guidance = dlg.findChild<QLabel*>(QStringLiteral("guidanceLabel"));
    ASSERT_NE(guidance, nullptr);
    EXPECT_EQ(guidance->textFormat(), Qt::PlainText) << "the card's text renders inert";

    PromptDialog none(PromptDialog::Kind::Notice, noticeOptions(NoticeKind::PinBlocked));
    EXPECT_EQ(none.findChild<QLabel*>(QStringLiteral("guidanceLabel")), nullptr) << "no guidance, no line";
}

// ----- the window -----------------------------------------------------------------

TEST(PromptDialogNotice, NoticeHasNoInputField)
{
    PromptDialog dlg(PromptDialog::Kind::Notice, noticeOptions(NoticeKind::KeyNotActive));
    EXPECT_EQ(dlg.findChild<InputWidgetBase*>(), nullptr) << "a notice asks for nothing";
    EXPECT_EQ(dlg.findChild<QLineEdit*>(), nullptr);
    auto* box = dlg.findChild<QDialogButtonBox*>();
    ASSERT_NE(box, nullptr);
    ASSERT_NE(box->button(QDialogButtonBox::Ok), nullptr);
    EXPECT_TRUE(box->button(QDialogButtonBox::Ok)->isEnabled()) << "there is nothing to fill in first";
    EXPECT_EQ(box->button(QDialogButtonBox::Cancel), nullptr) << "nothing to cancel: the holder only confirms";
    EXPECT_FALSE(dlg.windowTitle().isEmpty());
}

TEST(PromptDialogNotice, NoticeShowsTheClientChromeAndReaderLines)
{
    auto opts = noticeOptions(NoticeKind::PinBlocked, QStringLiteral("none"));
    opts.requester = QStringLiteral("test-client");
    opts.artifact = QStringLiteral("signature");
    opts.readerModel = QStringLiteral("Test Reader 1");
    opts.readerInterface = QStringLiteral("contact");
    opts.cardLabel = QStringLiteral("Test Holder");
    opts.keyLabel = QStringLiteral("Test Sign Key");
    PromptDialog dlg(PromptDialog::Kind::Notice, opts);

    auto* group = dlg.findChild<QGroupBox*>(QStringLiteral("clientSuppliedGroup"));
    ASSERT_NE(group, nullptr) << "who asked is framed as on every window";
    auto* requester = group->findChild<QLabel*>(QStringLiteral("requesterLabel"));
    ASSERT_NE(requester, nullptr);
    EXPECT_TRUE(requester->text().contains(QStringLiteral("test-client")));
    EXPECT_TRUE(labelText(dlg, "operationLabel").contains(QStringLiteral("Signing a document")));
    EXPECT_TRUE(labelText(dlg, "readerLabel").contains(QStringLiteral("Test Reader 1")));
    EXPECT_TRUE(labelText(dlg, "cardLabel").contains(QStringLiteral("Test Holder")));
    EXPECT_TRUE(labelText(dlg, "keyLabel").contains(QStringLiteral("Test Sign Key")));
    EXPECT_TRUE(labelText(dlg, "pinRoleLabel").contains(QStringLiteral("User PIN")));
}

// ----- through the service --------------------------------------------------------

TEST_F(PromptDialogNoticeServiceTest, UnknownKindIsAnError)
{
    std::optional<std::string> reply;
    PrompterService::showNoticeForTest("no_such_notice", serviceOptions("nonce:unknown"),
                                       [&reply](std::string status) { reply = std::move(status); });
    ASSERT_TRUE(reply.has_value()) << "an unknown kind is answered at once";
    EXPECT_EQ(*reply, "error");
    EXPECT_TRUE(PrompterService::registryForTest().empty()) << "no window for a kind this prompter does not know";
}

TEST_F(PromptDialogNoticeServiceTest, ConfirmingTheNoticeRepliesOk)
{
    std::optional<std::string> reply;
    PrompterService::showNoticeForTest("pin_blocked", serviceOptions("nonce:confirm"),
                                       [&reply](std::string status) { reply = std::move(status); });
    PromptDialog* dlg = windowNamed("nonce:confirm");
    ASSERT_NE(dlg, nullptr) << "a known notice stands as a window";
    EXPECT_EQ(labelText(*dlg, "noticeLabel"),
              QStringLiteral("This PIN is blocked. Only the card issuer can restore it."))
        << "the service lifts the kind and the recovery onto the window";
    EXPECT_FALSE(reply.has_value()) << "it answers when the window closes, not when it opens";
    auto* box = dlg->findChild<QDialogButtonBox*>();
    ASSERT_NE(box, nullptr);
    box->button(QDialogButtonBox::Ok)->click();
    ASSERT_TRUE(pumpUntil([&] { return reply.has_value(); }, std::chrono::seconds{5}));
    EXPECT_EQ(*reply, "ok");
    EXPECT_TRUE(PrompterService::registryForTest().empty());
}

TEST_F(PromptDialogNoticeServiceTest, CancelClosesTheNotice)
{
    std::optional<std::string> reply;
    PrompterService::showNoticeForTest("key_not_active", serviceOptions("nonce:notice"),
                                       [&reply](std::string status) { reply = std::move(status); });
    ASSERT_NE(windowNamed("nonce:notice"), nullptr);

    PrompterService::cancelForTest("nonce:other");
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    EXPECT_FALSE(reply.has_value()) << "a dismissal naming another window leaves this one standing";

    PrompterService::cancelForTest("nonce:notice");
    ASSERT_TRUE(pumpUntil([&] { return reply.has_value(); }, std::chrono::seconds{5}));
    EXPECT_EQ(*reply, "cancelled");
    EXPECT_TRUE(PrompterService::registryForTest().empty());
}

// The holder closing a notice -- Escape or the window's close button --
// acknowledges it, like its OK button. Only the agent's dismissal is
// "cancelled".
TEST_F(PromptDialogNoticeServiceTest, HolderClosingTheNoticeWithEscapeRepliesOk)
{
    std::optional<std::string> reply;
    PrompterService::showNoticeForTest("pin_blocked", serviceOptions("nonce:escape"),
                                       [&reply](std::string status) { reply = std::move(status); });
    PromptDialog* dlg = windowNamed("nonce:escape");
    ASSERT_NE(dlg, nullptr);
    QTest::keyClick(dlg, Qt::Key_Escape);
    ASSERT_TRUE(pumpUntil([&] { return reply.has_value(); }, std::chrono::seconds{5}));
    EXPECT_EQ(*reply, "ok");
    EXPECT_TRUE(PrompterService::registryForTest().empty());
}

TEST_F(PromptDialogNoticeServiceTest, HolderClosingTheNoticeWindowRepliesOk)
{
    std::optional<std::string> reply;
    PrompterService::showNoticeForTest("key_not_active", serviceOptions("nonce:close"),
                                       [&reply](std::string status) { reply = std::move(status); });
    PromptDialog* dlg = windowNamed("nonce:close");
    ASSERT_NE(dlg, nullptr);
    dlg->close(); // the window's close button
    ASSERT_TRUE(pumpUntil([&] { return reply.has_value(); }, std::chrono::seconds{5}));
    EXPECT_EQ(*reply, "ok");
}

TEST_F(PromptDialogNoticeServiceTest, ResetDismissesTheNoticeAsCancelled)
{
    std::optional<std::string> reply;
    PrompterService::showNoticeForTest("pin_transport", serviceOptions("nonce:reset"),
                                       [&reply](std::string status) { reply = std::move(status); });
    ASSERT_NE(windowNamed("nonce:reset"), nullptr);
    PrompterService::resetForTest();
    ASSERT_TRUE(pumpUntil([&] { return reply.has_value(); }, std::chrono::seconds{5}));
    EXPECT_EQ(*reply, "cancelled");
}

TEST_F(PromptDialogNoticeServiceTest, NoticeHonoursItsDeadline)
{
    auto options = serviceOptions("nonce:deadline");
    options.emplace(wire::kOptDeadlineMs, sdbus::Variant{std::uint32_t{120}});
    std::optional<std::string> reply;
    PrompterService::showNoticeForTest("pin_transport", options,
                                       [&reply](std::string status) { reply = std::move(status); });
    ASSERT_NE(windowNamed("nonce:deadline"), nullptr);
    ASSERT_TRUE(pumpUntil([&] { return reply.has_value(); }, std::chrono::seconds{5}))
        << "the notice never closed on its own deadline";
    EXPECT_EQ(*reply, "timeout");
    EXPECT_TRUE(PrompterService::registryForTest().empty());
}

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
