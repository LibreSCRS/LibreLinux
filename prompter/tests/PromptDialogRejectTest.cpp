// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Pins the close-from-outside path PrompterService's dismissal (Cancel and
// Reset) uses: a dismiss() queued on the window with Qt::QueuedConnection.
//   1. It closes the window with QDialog::Rejected -- for a secret window and
//      for a notice alike.
//   2. It is told apart from the holder closing the window: dismissed() is
//      true after it, and false after a plain reject(). A notice answers on
//      that difference ("cancelled" vs "ok").
//
// Runs under QT_QPA_PLATFORM=offscreen so no display server is required.

#include "PromptDialog.h"

#include <QApplication>
#include <QDialog>
#include <QMetaObject>
#include <QTimer>

#include <gtest/gtest.h>

using LibreLinux::Prompter::PromptDialog;

namespace {

PromptDialog::Options noticeOptions()
{
    PromptDialog::Options opts;
    opts.noticeKind = LibreLinux::PrompterWire::NoticeKind::KeyNotActive;
    return opts;
}

// Queue dismiss() exactly as the service does, once the loop is running.
void queueDismiss(PromptDialog& dlg)
{
    QTimer::singleShot(100, &dlg,
                       [&dlg] { QMetaObject::invokeMethod(&dlg, &PromptDialog::dismiss, Qt::QueuedConnection); });
}

} // namespace

TEST(PromptDialogReject, QueuedDismissClosesTheWindowAsRejected)
{
    int argc = 1;
    const char* argv[] = {"dialog-test"};
    QApplication app(argc, const_cast<char**>(argv));
    PromptDialog dlg(PromptDialog::Kind::Pin, PromptDialog::Options{}, nullptr);
    queueDismiss(dlg);
    EXPECT_EQ(dlg.exec(), QDialog::Rejected);
    EXPECT_TRUE(dlg.dismissed());
}

TEST(PromptDialogReject, QueuedDismissClosesANotice)
{
    int argc = 1;
    const char* argv[] = {"dialog-test"};
    QApplication app(argc, const_cast<char**>(argv));
    PromptDialog dlg(PromptDialog::Kind::Notice, noticeOptions(), nullptr);
    queueDismiss(dlg);
    EXPECT_EQ(dlg.exec(), QDialog::Rejected);
    EXPECT_TRUE(dlg.dismissed());
}

TEST(PromptDialogReject, HolderRejectIsNotADismissal)
{
    int argc = 1;
    const char* argv[] = {"dialog-test"};
    QApplication app(argc, const_cast<char**>(argv));
    PromptDialog dlg(PromptDialog::Kind::Notice, noticeOptions(), nullptr);
    QTimer::singleShot(100, &dlg, [&dlg] { dlg.reject(); });
    EXPECT_EQ(dlg.exec(), QDialog::Rejected);
    EXPECT_FALSE(dlg.dismissed()) << "the holder closing a window is not the agent dismissing it";
}
