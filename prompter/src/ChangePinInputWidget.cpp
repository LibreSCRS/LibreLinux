// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "ChangePinInputWidget.h"

#include "SecretMemfd.h"

#include <KLocalizedString>

#include <QByteArray>
#include <QCheckBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QRegularExpression>
#include <QRegularExpressionValidator>

#include <algorithm>
#include <cstddef>
#include <string_view>

namespace LibreLinux::Prompter {

namespace {

// One secret-entry line edit with a numeric length-range validator — the
// same QRegularExpressionValidator pattern as PinInputWidget (QIntValidator
// would overflow past 9 digits).
QLineEdit* makePinEdit(int minLen, int maxLen, const char* objectName, QWidget* parent)
{
    auto* edit = new QLineEdit(parent);
    edit->setObjectName(QString::fromLatin1(objectName));
    edit->setEchoMode(QLineEdit::Password);
    edit->setMaxLength(maxLen);
    edit->setInputMethodHints(Qt::ImhDigitsOnly | Qt::ImhSensitiveData | Qt::ImhHiddenText);
    const auto pattern = QStringLiteral("^[0-9]{%1,%2}$").arg(minLen).arg(maxLen);
    edit->setValidator(new QRegularExpressionValidator(QRegularExpression(pattern), parent));
    return edit;
}

} // namespace

ChangePinInputWidget::ChangePinInputWidget(int currentMin, int currentMax, int newMin, int newMax,
                                           const QString& pinLabel, const QString& currentFieldLabel,
                                           bool newPinOptional, QWidget* parent)
    : InputWidgetBase(parent), m_currentEdit(makePinEdit(currentMin, currentMax, "currentPinEdit", this)),
      // An empty new PIN is no signal -- only the explicit keep choice may
      // leave it out -- so the new fields take at least one digit whatever
      // lower bound the request carried.
      m_newEdit(makePinEdit(std::max(newMin, 1), newMax, "newPinEdit", this)),
      m_confirmEdit(makePinEdit(std::max(newMin, 1), newMax, "confirmPinEdit", this)), m_mismatchLabel(new QLabel(this))
{
    // %1 is the human-readable PIN role name (e.g. "signature PIN").
    // A "pin_<digits>" label is the agent-side selector synthesized for
    // records whose card profile carries no label — a machine identifier,
    // not a role name. Render the localized generic role for it, exactly
    // as for an absent label.
    static const QRegularExpression kSyntheticSelector(QStringLiteral("^pin_[0-9]+$"));
    const bool machineLabel = kSyntheticSelector.match(pinLabel).hasMatch();
    const QString role = (pinLabel.isEmpty() || machineLabel) ? i18nc("@item generic PIN role name", "PIN") : pinLabel;

    // Named locals (not inline addRow() temporaries) so each can carry a
    // setBuddy() -- addRow(QWidget*, QWidget*) does not set one on its own,
    // and three identical unlabelled password boxes in tab order is the
    // actual defect a missing name on just the first field would miss.
    auto* currentLabel =
        new QLabel(currentFieldLabel.isEmpty() ? i18nc("@label:textbox current PIN entry field", "Current %1:", role)
                                               : currentFieldLabel,
                   this);
    currentLabel->setBuddy(m_currentEdit);
    auto* newLabel = new QLabel(i18nc("@label:textbox new PIN entry field", "New %1:", role), this);
    newLabel->setBuddy(m_newEdit);
    auto* confirmLabel = new QLabel(i18nc("@label:textbox new PIN confirmation field", "Confirm new %1:", role), this);
    confirmLabel->setBuddy(m_confirmEdit);

    auto* layout = new QFormLayout(this);
    layout->addRow(currentLabel, m_currentEdit);
    // The holder chooses to keep the PIN; an empty field never says it.
    if (newPinOptional) {
        // %1 is the PIN's role, e.g. "User PIN".
        m_keepCheck = new QCheckBox(
            i18nc("@option:check keep the PIN the card has instead of setting a new one", "Keep the existing %1", role),
            this);
        m_keepCheck->setObjectName(QStringLiteral("keepPinCheck"));
        layout->addRow(m_keepCheck);
        connect(m_keepCheck, &QCheckBox::toggled, this, &ChangePinInputWidget::applyKeepChoice);
    }
    layout->addRow(newLabel, m_newEdit);
    layout->addRow(confirmLabel, m_confirmEdit);

    // Inline mismatch error — hidden until an accept attempt with a confirm
    // entry that differs from the new PIN. Plain text, prompter chrome.
    m_mismatchLabel->setObjectName(QStringLiteral("confirmMismatchError"));
    m_mismatchLabel->setText(i18nc("@info:status inline error under the confirmation field",
                                   "The confirmation does not match the new %1.", role));
    m_mismatchLabel->setWordWrap(true);
    m_mismatchLabel->setTextFormat(Qt::PlainText);
    m_mismatchLabel->hide();
    layout->addRow(m_mismatchLabel);

    for (QLineEdit* edit : {m_currentEdit, m_newEdit, m_confirmEdit}) {
        connect(edit, &QLineEdit::textChanged, this, &InputWidgetBase::validityChanged);
    }
    // A stale mismatch error must clear as soon as either compared entry
    // changes — the user is correcting the input the error complained about.
    connect(m_newEdit, &QLineEdit::textChanged, this, &ChangePinInputWidget::clearConfirmMismatch);
    connect(m_confirmEdit, &QLineEdit::textChanged, this, &ChangePinInputWidget::clearConfirmMismatch);
    setFocusProxy(m_currentEdit);
}

ChangePinInputWidget::~ChangePinInputWidget()
{
    // Defence-in-depth scrub for the cancel path (capture never ran); the
    // authoritative cleansing happens at the sealed-memfd boundary.
    scrubEdit(m_currentEdit);
    scrubEdit(m_newEdit);
    scrubEdit(m_confirmEdit);
}

void ChangePinInputWidget::scrubEdit(QLineEdit* edit)
{
    // Same best-effort COW caveat as PinInputWidget::scrubEdit: overwrite
    // with same-length filler, then clear. Only the length is inspected —
    // the value itself is not consumed here.
    const int len = edit->text().size();
    if (len > 0) {
        edit->setText(QString(len, QLatin1Char('0')));
    }
    edit->clear();
}

QString ChangePinInputWidget::readCurrentFieldValue() const
{
    return m_currentEdit->text();
}

QString ChangePinInputWidget::readNewFieldValue() const
{
    return m_newEdit->text();
}

QString ChangePinInputWidget::readConfirmFieldValue() const
{
    return m_confirmEdit->text();
}

int ChangePinInputWidget::captureSecretFd()
{
    QByteArray utf8 = readCurrentFieldValue().toUtf8();
    const int fd = makeSealedSecretFd(std::string_view{utf8.constData(), static_cast<std::size_t>(utf8.size())});
    utf8.fill('\0');
    scrubEdit(m_currentEdit);
    return fd;
}

int ChangePinInputWidget::captureNewSecretFd()
{
    if (keepChosen()) {
        // Nothing was asked for, so nothing is read: the new and confirm
        // buffers are only scrubbed, and the kept PIN is said by the reply
        // word, never by this empty secret.
        scrubEdit(m_newEdit);
        scrubEdit(m_confirmEdit);
        return makeEmptySealedFd();
    }
    QByteArray utf8 = readNewFieldValue().toUtf8();
    const int fd = makeSealedSecretFd(std::string_view{utf8.constData(), static_cast<std::size_t>(utf8.size())});
    utf8.fill('\0');
    scrubEdit(m_newEdit);
    // The confirm buffer holds a copy of the new PIN and has served its
    // validation purpose — scrub it here, WITHOUT consuming its value.
    scrubEdit(m_confirmEdit);
    return fd;
}

bool ChangePinInputWidget::isValid() const
{
    if (!m_currentEdit->hasAcceptableInput()) {
        return false;
    }
    return keepChosen() || (m_newEdit->hasAcceptableInput() && m_confirmEdit->hasAcceptableInput());
}

bool ChangePinInputWidget::confirmMatchesNew() const
{
    // A kept PIN sets nothing, so there is nothing to confirm.
    return keepChosen() || readNewFieldValue() == readConfirmFieldValue();
}

bool ChangePinInputWidget::keepChosen() const
{
    return m_keepCheck != nullptr && m_keepCheck->isChecked();
}

void ChangePinInputWidget::applyKeepChoice(bool keep)
{
    m_newEdit->setEnabled(!keep);
    m_confirmEdit->setEnabled(!keep);
    clearConfirmMismatch();
    Q_EMIT validityChanged();
}

void ChangePinInputWidget::showConfirmMismatch()
{
    m_mismatchLabel->show();
    m_confirmEdit->setFocus();
    m_confirmEdit->selectAll();
}

void ChangePinInputWidget::clearConfirmMismatch()
{
    m_mismatchLabel->hide();
}

} // namespace LibreLinux::Prompter
