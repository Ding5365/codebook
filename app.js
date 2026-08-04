// CodeBook - Bitwarden 风格密码管理器

// 加密常量
const PBKDF2_ITERATIONS = 600000;   // PBKDF2-SHA256 迭代次数(OWASP 2023 建议)
const SALT_LENGTH = 16;             // 派生密钥的盐长度(字节,每个 vault 固定一次)
const IV_LENGTH = 12;               // AES-GCM IV 长度(字节,每次保存重新生成)
const VAULT_VERSION = 2;            // 存储格式版本号
const CLIPBOARD_CLEAR_MS = 30000;   // 复制后自动清空剪贴板的延时

// 当前会话的密钥材料(解锁后填充,锁定时清空)
let vaultKey = null;                // CryptoKey(AES-GCM,不可导出)
let vaultSalt = null;               // Uint8Array(保存时复用,无需再次提示密码)
let vaultIterations = PBKDF2_ITERATIONS;
let clipboardClearTimer = null;     // 剪贴板自动清除定时器句柄

// 状态管理
const state = {
    items: [],
    currentFilter: 'all',
    selectedItemId: null,
    isEditing: false
};

// DOM 元素
const $ = (id) => document.getElementById(id);

const dom = {
    // 登录
    loginScreen: $('login-screen'),
    app: $('app'),
    loginForm: $('login-form'),
    masterPassword: $('master-password'),
    confirmPassword: $('confirm-password'),
    confirmGroup: $('confirm-group'),
    loginBtn: $('login-btn'),
    loginError: $('login-error'),
    toggleMasterPwd: $('toggle-master-pwd'),

    // 侧边栏
    navItems: document.querySelectorAll('.nav-item'),
    countAll: $('count-all'),
    countLogin: $('count-login'),
    countCard: $('count-card'),
    countNote: $('count-note'),
    countFavorite: $('count-favorite'),

    // 工具栏
    searchInput: $('search-input'),
    btnAdd: $('btn-add'),
    btnAddEmpty: $('btn-add-empty'),
    currentViewTitle: $('current-view-title'),

    // 内容区
    itemsList: $('items-list'),
    emptyState: $('empty-state'),

    // 详情面板
    detailPanel: $('detail-panel'),
    detailIcon: $('detail-icon'),
    detailName: $('detail-name'),
    detailBody: $('detail-body'),
    btnEdit: $('btn-edit'),
    btnFavorite: $('btn-favorite'),
    btnDelete: $('btn-delete'),
    btnCloseDetail: $('btn-close-detail'),

    // 添加模态框
    modalAdd: $('modal-add'),
    modalAddTitle: $('modal-add-title'),
    addForm: $('add-form'),
    itemId: $('item-id'),
    itemType: $('item-type'),
    itemName: $('item-name'),
    itemUrl: $('item-url'),
    itemUsername: $('item-username'),
    itemPassword: $('item-password'),
    itemTotp: $('item-totp'),
    itemNotes: $('item-notes'),
    itemFavorite: $('item-favorite'),
    loginFields: $('login-fields'),
    cardFields: $('card-fields'),
    noteFields: $('note-fields'),
    cardNumber: $('card-number'),
    cardExpiry: $('card-expiry'),
    cardCvv: $('card-cvv'),
    cardHolder: $('card-holder'),
    cardIssuer: $('card-issuer'),
    noteContent: $('note-content'),
    toggleItemPwd: $('toggle-item-pwd'),
    btnGeneratePwd: $('btn-generate-pwd'),
    pwdStrength: $('pwd-strength'),
    closeAddModal: $('close-add-modal'),
    btnCancelAdd: $('btn-cancel-add'),

    // 导入模态框
    modalImport: $('modal-import'),
    closeImportModal: $('close-import-modal'),
    importCsvBtn: $('import-csv-btn'),
    importJsonBtn: $('import-json-btn'),
    importBitwardenBtn: $('import-bitwarden-btn'),
    fileInput: $('file-input'),

    // 导出模态框
    modalExport: $('modal-export'),
    closeExportModal: $('close-export-modal'),
    exportCsvBtn: $('export-csv-btn'),
    exportJsonBtn: $('export-json-btn'),

    // 密码生成器
    modalGenerator: $('modal-generator'),
    closeGeneratorModal: $('close-generator-modal'),
    generatedPassword: $('generated-password'),
    copyGenerated: $('copy-generated'),
    regenerate: $('regenerate'),
    genLength: $('gen-length'),
    lengthDisplay: $('length-display'),
    genUppercase: $('gen-uppercase'),
    genLowercase: $('gen-lowercase'),
    genNumbers: $('gen-numbers'),
    genSymbols: $('gen-symbols'),
    passwordOptions: $('password-options'),
    passphraseOptions: $('passphrase-options'),
    genSeparator: $('gen-separator'),
    genCapitalize: $('gen-capitalize'),
    btnUsePassword: $('btn-use-password'),
    typeBtns: document.querySelectorAll('.type-btn'),

    // 侧边栏按钮
    btnImport: $('btn-import'),
    btnExport: $('btn-export'),
    btnGenerator: $('btn-generator'),
    btnLock: $('btn-lock'),

    // 提示
    toast: $('toast')
};

// 工具函数
function generateId() {
    return Date.now().toString(36) + Math.random().toString(36).substr(2, 9);
}

function hashPassword(password) {
    let hash = 0;
    for (let i = 0; i < password.length; i++) {
        const char = password.charCodeAt(i);
        hash = ((hash << 5) - hash) + char;
        hash = hash & hash;
    }
    return hash.toString(36);
}

function showToast(message, type = 'success') {
    dom.toast.textContent = message;
    dom.toast.className = `toast ${type}`;
    dom.toast.classList.remove('hidden');
    setTimeout(() => dom.toast.classList.add('hidden'), 2500);
}

function copyToClipboard(text) {
    if (!text) return;
    const onCopied = () => {
        showToast('已复制(30 秒后自动清除)');
        scheduleClipboardClear();
    };
    navigator.clipboard.writeText(text).then(onCopied).catch(() => {
        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        textarea.select();
        document.execCommand('copy');
        document.body.removeChild(textarea);
        onCopied();
    });
}

// 复制敏感数据后延时自动清空剪贴板;新复制会重置计时
function scheduleClipboardClear() {
    if (clipboardClearTimer) clearTimeout(clipboardClearTimer);
    clipboardClearTimer = setTimeout(() => {
        navigator.clipboard.writeText('').catch(() => {});
        clipboardClearTimer = null;
    }, CLIPBOARD_CLEAR_MS);
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text || '';
    return div.innerHTML;
}

// === 加密工具(WebCrypto:PBKDF2 + AES-256-GCM)===

// Uint8Array <-> base64(走二进制字符串中间量,兼容任意字节;btoa/atob 对 >0xFF 会出错)
function bytesToBase64(bytes) {
    let binary = '';
    const chunkSize = 0x8000; // 防止 String.fromCharCode.apply 栈溢出
    for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
}

function base64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

// 用主密码 + salt 派生不可导出的 AES-256-GCM 密钥
async function deriveKey(password, salt, iterations) {
    const keyMaterial = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(password),
        'PBKDF2',
        false,
        ['deriveKey']
    );
    return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
        keyMaterial,
        { name: 'AES-GCM', length: 256 },
        false,            // extractable —— 原始密钥永不可读
        ['encrypt', 'decrypt']
    );
}

// 加密整个 items 数组,返回 { iv, data }(均为 base64)
async function encryptVault(items, key) {
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH)); // 每次新 IV
    const plaintext = new TextEncoder().encode(JSON.stringify(items));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext);
    return { iv: bytesToBase64(iv), data: bytesToBase64(new Uint8Array(ciphertext)) };
}

// 解密 vault;密钥错误或数据损坏时抛 OperationError
async function decryptVault(entry, key) {
    const iv = base64ToBytes(entry.iv);
    const ciphertext = base64ToBytes(entry.data);
    const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
    return JSON.parse(new TextDecoder().decode(plaintext));
}

function getTypeIcon(type) {
    const icons = {
        login: '🔐',
        card: '💳',
        note: '📝'
    };
    return icons[type] || '🔐';
}

function getTypeName(type) {
    const names = {
        login: '登录信息',
        card: '银行卡',
        note: '安全笔记'
    };
    return names[type] || '登录信息';
}

function getPasswordStrength(password) {
    if (!password) return null;
    let strength = 0;
    if (password.length >= 8) strength++;
    if (password.length >= 12) strength++;
    if (/[a-z]/.test(password) && /[A-Z]/.test(password)) strength++;
    if (/\d/.test(password)) strength++;
    if (/[^a-zA-Z0-9]/.test(password)) strength++;

    if (strength <= 2) return { level: '弱', color: '#EA5455', percent: 33 };
    if (strength <= 3) return { level: '中', color: '#FF9F43', percent: 66 };
    return { level: '强', color: '#28C76F', percent: 100 };
}

// 数据持久化(加密)
async function saveData() {
    if (!vaultKey) throw new Error('NO_KEY');
    const { iv, data } = await encryptVault(state.items, vaultKey);
    localStorage.setItem('codebook_vault', JSON.stringify({
        version: VAULT_VERSION,
        salt: bytesToBase64(vaultSalt),
        iterations: vaultIterations,
        iv,
        data
    }));
}

// 同步读取原始 vault 记录(不解密)。返回 null=无 vault,{version:2,...}=v2 加密,{items,masterHash}=v1 明文
function getVaultEntry() {
    try {
        const raw = localStorage.getItem('codebook_vault');
        if (!raw) return null;
        return JSON.parse(raw);
    } catch (e) {
        return null;
    }
}

// 主密码管理
function initLogin() {
    const entry = getVaultEntry();
    if (entry) {
        // 已有 vault(v2 加密 或 v1 明文)—— 解锁模式
        dom.loginBtn.textContent = '解锁';
        dom.confirmGroup.classList.add('hidden');
    } else {
        // 无 vault —— 创建模式,需要二次确认
        dom.loginBtn.textContent = '创建保险库';
        dom.confirmGroup.classList.remove('hidden');
    }
}

async function handleLogin(e) {
    e.preventDefault();
    const password = dom.masterPassword.value;
    const entry = getVaultEntry();

    // 重入保护:异步派生/解密期间禁用按钮
    dom.loginBtn.disabled = true;
    try {
        if (!entry) {
            // === 新建 vault ===
            const confirm = dom.confirmPassword.value;
            if (password.length < 6) {
                dom.loginError.textContent = '密码至少需要6个字符';
                return;
            }
            if (password !== confirm) {
                dom.loginError.textContent = '两次输入的密码不一致';
                return;
            }
            vaultSalt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
            vaultIterations = PBKDF2_ITERATIONS;
            vaultKey = await deriveKey(password, vaultSalt, vaultIterations);
            state.items = [];
            await saveData();   // 写入加密的空 vault,之后刷新即按 v2 解锁
            showApp();
        } else if (entry.version === VAULT_VERSION) {
            // === v2 加密 vault:解密验证密码 ===
            const salt = base64ToBytes(entry.salt);
            const key = await deriveKey(password, salt, entry.iterations || PBKDF2_ITERATIONS);
            try {
                state.items = await decryptVault(entry, key);
            } catch (err) {
                // AES-GCM 认证失败 = 密码错误(也可能是数据损坏,二者无法区分)
                console.error('解密失败:', err);
                dom.loginError.textContent = '主密码错误';
                dom.masterPassword.value = '';
                dom.masterPassword.focus();
                return;
            }
            vaultKey = key;
            vaultSalt = salt;
            vaultIterations = entry.iterations || PBKDF2_ITERATIONS;
            showApp();
        } else if (entry.masterHash !== undefined) {
            // === v1 明文 vault:用旧 hash 验证密码后迁移到 v2 ===
            if (hashPassword(password) !== entry.masterHash) {
                dom.loginError.textContent = '主密码错误';
                dom.masterPassword.value = '';
                dom.masterPassword.focus();
                return;
            }
            vaultSalt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
            vaultIterations = PBKDF2_ITERATIONS;
            vaultKey = await deriveKey(password, vaultSalt, vaultIterations);
            state.items = entry.items || [];
            await saveData();   // 覆盖为 v2 加密格式,完成迁移
            showApp();
        } else {
            // 未知格式 —— 不静默当新建,避免覆盖
            dom.loginError.textContent = '数据格式未知,无法解锁';
            console.error('未知 vault 格式:', entry);
        }
    } finally {
        dom.loginBtn.disabled = false;
    }
}

function showApp() {
    dom.loginScreen.classList.add('hidden');
    dom.app.classList.remove('hidden');
    dom.loginError.textContent = '';
    dom.masterPassword.value = '';
    dom.confirmPassword.value = '';
    updateCounts();
    renderItems();
}

function lockApp() {
    vaultKey = null;
    vaultSalt = null;
    state.items = [];            // 清掉内存中的明文数据
    state.selectedItemId = null;
    dom.app.classList.add('hidden');
    dom.loginScreen.classList.remove('hidden');
    dom.detailPanel.classList.add('hidden');
    initLogin();
}

// 项目操作
function getFilteredItems() {
    let items = [...state.items];
    const search = dom.searchInput.value.toLowerCase().trim();

    // 按类型过滤
    if (state.currentFilter === 'favorite') {
        items = items.filter(i => i.favorite);
    } else if (state.currentFilter !== 'all') {
        items = items.filter(i => i.type === state.currentFilter);
    }

    // 搜索过滤
    if (search) {
        items = items.filter(i =>
            (i.name && i.name.toLowerCase().includes(search)) ||
            (i.username && i.username.toLowerCase().includes(search)) ||
            (i.url && i.url.toLowerCase().includes(search))
        );
    }

    // 按名称排序
    items.sort((a, b) => (a.name || '').localeCompare(b.name || ''));

    return items;
}

function updateCounts() {
    dom.countAll.textContent = state.items.length;
    dom.countLogin.textContent = state.items.filter(i => i.type === 'login').length;
    dom.countCard.textContent = state.items.filter(i => i.type === 'card').length;
    dom.countNote.textContent = state.items.filter(i => i.type === 'note').length;
    dom.countFavorite.textContent = state.items.filter(i => i.favorite).length;
}

function renderItems() {
    const items = getFilteredItems();

    if (items.length === 0) {
        dom.itemsList.classList.add('hidden');
        dom.emptyState.classList.remove('hidden');
    } else {
        dom.itemsList.classList.remove('hidden');
        dom.emptyState.classList.add('hidden');

        dom.itemsList.innerHTML = items.map(item => {
            let subtitle = '';
            if (item.type === 'login') subtitle = item.username || item.url || '';
            else if (item.type === 'card') subtitle = item.cardNumber ? `**** ${item.cardNumber.slice(-4)}` : '';
            else subtitle = item.noteContent ? item.noteContent.substring(0, 50) : '';

            return `
                <div class="item-card ${state.selectedItemId === item.id ? 'selected' : ''}" data-id="${item.id}">
                    <div class="item-icon">${getTypeIcon(item.type)}</div>
                    <div class="item-info">
                        <div class="item-name">${escapeHtml(item.name)}</div>
                        <div class="item-subtitle">${escapeHtml(subtitle)}</div>
                    </div>
                    <div class="item-actions">
                        <button class="btn-icon copy-username" title="复制用户名" data-id="${item.id}">
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
                                <circle cx="12" cy="7" r="4"></circle>
                            </svg>
                        </button>
                        <button class="btn-icon copy-password" title="复制密码" data-id="${item.id}">
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
                                <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
                            </svg>
                        </button>
                    </div>
                </div>
            `;
        }).join('');
    }

    updateCounts();
}

function selectItem(id) {
    state.selectedItemId = id;
    const item = state.items.find(i => i.id === id);
    if (!item) return;

    // 更新列表选中状态
    document.querySelectorAll('.item-card').forEach(card => {
        card.classList.toggle('selected', card.dataset.id === id);
    });

    // 显示详情面板
    dom.detailPanel.classList.remove('hidden');
    dom.detailIcon.textContent = getTypeIcon(item.type);
    dom.detailName.textContent = item.name;

    // 更新收藏按钮状态
    dom.btnFavorite.classList.toggle('active', item.favorite);

    // 渲染详情内容
    let html = '';

    if (item.type === 'login') {
        html += createDetailField('网址', item.url, 'url', 'url');
        html += createDetailField('用户名', item.username, 'text', 'username');
        html += createDetailField('密码', item.password, 'password', 'password');
        if (item.totp) {
            html += createDetailField('验证码', item.totp, 'text', 'totp');
        }
    } else if (item.type === 'card') {
        html += createDetailField('卡号', item.cardNumber, 'text', 'cardNumber');
        html += createDetailField('有效期', item.cardExpiry, 'text', 'cardExpiry');
        html += createDetailField('CVV', item.cardCvv, 'password', 'cardCvv');
        html += createDetailField('持卡人', item.cardHolder, 'text', 'cardHolder');
        html += createDetailField('发卡行', item.cardIssuer, 'text', 'cardIssuer');
    } else if (item.type === 'note') {
        html += `
            <div class="detail-field">
                <div class="detail-field-label">笔记内容</div>
                <div class="detail-notes">${escapeHtml(item.noteContent)}</div>
            </div>
        `;
    }

    if (item.notes) {
        html += `
            <div class="detail-field">
                <div class="detail-field-label">备注</div>
                <div class="detail-notes">${escapeHtml(item.notes)}</div>
            </div>
        `;
    }

    dom.detailBody.innerHTML = html;
}

function createDetailField(label, value, type, field) {
    if (!value) return '';
    const isPassword = type === 'password';
    return `
        <div class="detail-field">
            <div class="detail-field-label">${label}</div>
            <div class="detail-field-value ${isPassword ? 'password' : ''}">
                <span>${isPassword ? '••••••••' : escapeHtml(value)}</span>
                <button class="copy-btn" data-field="${field}" title="复制">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
                        <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
                    </svg>
                </button>
            </div>
        </div>
    `;
}

function closeDetail() {
    state.selectedItemId = null;
    dom.detailPanel.classList.add('hidden');
    document.querySelectorAll('.item-card').forEach(card => card.classList.remove('selected'));
}

// 添加/编辑模态框
function openAddModal(editId = null) {
    state.isEditing = !!editId;
    dom.modalAddTitle.textContent = editId ? '编辑项目' : '添加项目';
    dom.itemId.value = editId || '';
    dom.addForm.reset();
    dom.pwdStrength.innerHTML = '';

    if (editId) {
        const item = state.items.find(i => i.id === editId);
        if (item) {
            dom.itemType.value = item.type;
            dom.itemName.value = item.name || '';
            dom.itemUrl.value = item.url || '';
            dom.itemUsername.value = item.username || '';
            dom.itemPassword.value = item.password || '';
            dom.itemTotp.value = item.totp || '';
            dom.itemNotes.value = item.notes || '';
            dom.itemFavorite.checked = item.favorite || false;
            dom.cardNumber.value = item.cardNumber || '';
            dom.cardExpiry.value = item.cardExpiry || '';
            dom.cardCvv.value = item.cardCvv || '';
            dom.cardHolder.value = item.cardHolder || '';
            dom.cardIssuer.value = item.cardIssuer || '';
            dom.noteContent.value = item.noteContent || '';
        }
    }

    updateTypeFields();
    updatePasswordStrength();
    dom.modalAdd.classList.remove('hidden');
    dom.itemName.focus();
}

function closeAddModal() {
    dom.modalAdd.classList.add('hidden');
}

function updateTypeFields() {
    const type = dom.itemType.value;
    dom.loginFields.classList.toggle('hidden', type !== 'login');
    dom.cardFields.classList.toggle('hidden', type !== 'card');
    dom.noteFields.classList.toggle('hidden', type !== 'note');
}

function updatePasswordStrength() {
    const password = dom.itemPassword.value;
    const strength = getPasswordStrength(password);
    if (strength) {
        dom.pwdStrength.innerHTML = `<div class="password-strength-bar" style="width: ${strength.percent}%; background: ${strength.color}"></div>`;
    } else {
        dom.pwdStrength.innerHTML = '';
    }
}

async function handleSaveItem(e) {
    e.preventDefault();

    const id = dom.itemId.value;
    const type = dom.itemType.value;

    const item = {
        id: id || generateId(),
        type: type,
        name: dom.itemName.value.trim(),
        favorite: dom.itemFavorite.checked,
        notes: dom.itemNotes.value.trim(),
        createdAt: id ? (state.items.find(i => i.id === id)?.createdAt || new Date().toISOString()) : new Date().toISOString(),
        updatedAt: new Date().toISOString()
    };

    if (type === 'login') {
        item.url = dom.itemUrl.value.trim();
        item.username = dom.itemUsername.value.trim();
        item.password = dom.itemPassword.value;
        item.totp = dom.itemTotp.value.trim();
    } else if (type === 'card') {
        item.cardNumber = dom.cardNumber.value.replace(/\s/g, '');
        item.cardExpiry = dom.cardExpiry.value.trim();
        item.cardCvv = dom.cardCvv.value;
        item.cardHolder = dom.cardHolder.value.trim();
        item.cardIssuer = dom.cardIssuer.value.trim();
    } else if (type === 'note') {
        item.noteContent = dom.noteContent.value;
    }

    if (id) {
        const index = state.items.findIndex(i => i.id === id);
        if (index !== -1) state.items[index] = item;
    } else {
        state.items.push(item);
    }

    await saveData();
    renderItems();
    closeAddModal();

    if (state.selectedItemId === id) {
        selectItem(id);
    }

    showToast(id ? '项目已更新' : '项目已添加');
}

async function deleteItem(id) {
    if (!confirm('确定要删除此项目吗？此操作无法撤销。')) return;
    state.items = state.items.filter(i => i.id !== id);
    await saveData();
    if (state.selectedItemId === id) closeDetail();
    renderItems();
    showToast('项目已删除');
}

async function toggleFavorite(id) {
    const item = state.items.find(i => i.id === id);
    if (item) {
        item.favorite = !item.favorite;
        await saveData();
        renderItems();
        if (state.selectedItemId === id) {
            dom.btnFavorite.classList.toggle('active', item.favorite);
        }
        updateCounts();
    }
}

// 导入功能
function openImportModal() {
    dom.modalImport.classList.remove('hidden');
}

function closeImportModal() {
    dom.modalImport.classList.add('hidden');
}

function handleFileImport(type) {
    dom.fileInput.accept = type === 'csv' ? '.csv' : '.json';
    dom.fileInput.onchange = (e) => {
        const file = e.target.files[0];
        if (!file) return;

        const reader = new FileReader();
        reader.onload = async (event) => {
            try {
                let entries;
                const content = event.target.result;

                if (type === 'csv') {
                    entries = parseCSV(content);
                } else {
                    const parsed = JSON.parse(content);
                    // 支持 Bitwarden 导出格式
                    if (parsed.items) {
                        entries = parsed.items.map(item => ({
                            type: item.type === 1 ? 'login' : item.type === 2 ? 'note' : item.type === 3 ? 'card' : 'login',
                            name: item.name,
                            url: item.login?.uris?.[0]?.uri || '',
                            username: item.login?.username || '',
                            password: item.login?.password || '',
                            notes: item.notes || '',
                            favorite: item.favorite || false
                        }));
                    } else {
                        entries = Array.isArray(parsed) ? parsed : [parsed];
                    }
                }

                let addedCount = 0;
                entries.forEach(entry => {
                    if (entry.name) {
                        const item = {
                            id: generateId(),
                            type: entry.type || 'login',
                            name: entry.name,
                            favorite: entry.favorite || false,
                            notes: entry.notes || '',
                            createdAt: new Date().toISOString(),
                            updatedAt: new Date().toISOString()
                        };

                        if (item.type === 'login') {
                            item.url = entry.url || '';
                            item.username = entry.username || '';
                            item.password = entry.password || '';
                        } else if (item.type === 'card') {
                            item.cardNumber = entry.cardNumber || '';
                            item.cardExpiry = entry.cardExpiry || '';
                            item.cardCvv = entry.cardCvv || '';
                            item.cardHolder = entry.cardHolder || '';
                            item.cardIssuer = entry.cardIssuer || '';
                        } else if (item.type === 'note') {
                            item.noteContent = entry.noteContent || entry.content || '';
                        }

                        state.items.push(item);
                        addedCount++;
                    }
                });

                await saveData();
                renderItems();
                closeImportModal();
                showToast(`成功导入 ${addedCount} 个项目`);
            } catch (error) {
                showToast('导入失败: ' + error.message, 'error');
            }
        };
        reader.readAsText(file);
    };
    dom.fileInput.value = '';
    dom.fileInput.click();
}

function parseCSV(text) {
    const lines = text.split('\n').filter(line => line.trim());
    if (lines.length < 2) return [];

    const headers = lines[0].split(',').map(h => h.trim().toLowerCase().replace(/"/g, ''));
    const entries = [];

    for (let i = 1; i < lines.length; i++) {
        const values = lines[i].match(/(".*?"|[^",\s]+)(?=\s*,|\s*$)/g) || [];
        const entry = {};
        headers.forEach((header, index) => {
            let value = values[index] || '';
            value = value.replace(/^"|"$/g, '').replace(/""/g, '"');
            entry[header] = value;
        });
        entries.push(entry);
    }

    return entries;
}

// 导出功能
function openExportModal() {
    dom.modalExport.classList.remove('hidden');
}

function closeExportModal() {
    dom.modalExport.classList.add('hidden');
}

function exportAsCSV() {
    const headers = ['name', 'type', 'url', 'username', 'password', 'notes', 'favorite'];
    const csv = [
        headers.join(','),
        ...state.items.map(item =>
            headers.map(h => {
                let value = '';
                if (h === 'url') value = item.url || '';
                else if (h === 'username') value = item.username || '';
                else if (h === 'password') value = item.password || '';
                else value = String(item[h] || '');
                return `"${value.replace(/"/g, '""')}"`;
            }).join(',')
        )
    ].join('\n');

    downloadFile(csv, 'codebook_export.csv', 'text/csv');
    closeExportModal();
    showToast('导出成功');
}

function exportAsJSON() {
    const json = JSON.stringify(state.items, null, 2);
    downloadFile(json, 'codebook_export.json', 'application/json');
    closeExportModal();
    showToast('导出成功');
}

function downloadFile(content, filename, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// 密码生成器
function openGeneratorModal() {
    dom.modalGenerator.classList.remove('hidden');
    generateNewPassword();
}

function closeGeneratorModal() {
    dom.modalGenerator.classList.add('hidden');
}

function generateNewPassword() {
    const isPassphrase = document.querySelector('.type-btn.active')?.dataset.type === 'passphrase';

    if (isPassphrase) {
        return generatePassphrase();
    }

    const length = parseInt(dom.genLength.value);
    let chars = '';
    if (dom.genUppercase.checked) chars += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    if (dom.genLowercase.checked) chars += 'abcdefghijklmnopqrstuvwxyz';
    if (dom.genNumbers.checked) chars += '0123456789';
    if (dom.genSymbols.checked) chars += '!@#$%^&*()_+-=[]{}|;:,.<>?';

    if (!chars) {
        dom.generatedPassword.value = '';
        return '';
    }

    let password = '';
    const array = new Uint32Array(length);
    crypto.getRandomValues(array);
    for (let i = 0; i < length; i++) {
        password += chars[array[i] % chars.length];
    }

    dom.generatedPassword.value = password;
    return password;
}

function generatePassphrase() {
    const words = ['apple', 'banana', 'cherry', 'dragon', 'eagle', 'falcon', 'grape', 'honey', 'igloo', 'jungle',
        'kite', 'lemon', 'mango', 'noble', 'ocean', 'pearl', 'queen', 'river', 'storm', 'tiger',
        'ultra', 'vivid', 'whale', 'xenon', 'yield', 'zebra', 'amber', 'blaze', 'coral', 'dawn',
        'ember', 'frost', 'glyph', 'haven', 'ivory', 'jewel', 'karma', 'lotus', 'mist', 'nova',
        'orbit', 'pixel', 'quartz', 'ridge', 'solar', 'tempo', 'unity', 'vault', 'wave', 'xray'];

    const length = parseInt(dom.genLength.value);
    const wordCount = Math.max(3, Math.floor(length / 5));
    const separator = dom.genSeparator.value;
    const capitalize = dom.genCapitalize.checked;

    let passphrase = [];
    const array = new Uint32Array(wordCount);
    crypto.getRandomValues(array);

    for (let i = 0; i < wordCount; i++) {
        let word = words[array[i] % words.length];
        if (capitalize) word = word.charAt(0).toUpperCase() + word.slice(1);
        passphrase.push(word);
    }

    const result = passphrase.join(separator);
    dom.generatedPassword.value = result;
    return result;
}

// 事件监听
function initEventListeners() {
    // 登录
    dom.loginForm.addEventListener('submit', handleLogin);
    dom.toggleMasterPwd.addEventListener('click', () => {
        dom.masterPassword.type = dom.masterPassword.type === 'password' ? 'text' : 'password';
    });

    // 侧边栏导航
    dom.navItems.forEach(item => {
        item.addEventListener('click', () => {
            dom.navItems.forEach(i => i.classList.remove('active'));
            item.classList.add('active');
            state.currentFilter = item.dataset.filter;

            const titles = {
                all: '所有项目',
                login: '登录信息',
                card: '银行卡',
                note: '安全笔记',
                favorite: '收藏夹'
            };
            dom.currentViewTitle.textContent = titles[state.currentFilter] || '所有项目';

            closeDetail();
            renderItems();
        });
    });

    // 搜索
    dom.searchInput.addEventListener('input', renderItems);

    // 添加按钮
    dom.btnAdd.addEventListener('click', () => openAddModal());
    dom.btnAddEmpty?.addEventListener('click', () => openAddModal());

    // 项目列表点击
    dom.itemsList.addEventListener('click', (e) => {
        const card = e.target.closest('.item-card');
        const copyUsernameBtn = e.target.closest('.copy-username');
        const copyPasswordBtn = e.target.closest('.copy-password');

        if (copyUsernameBtn) {
            e.stopPropagation();
            const item = state.items.find(i => i.id === copyUsernameBtn.dataset.id);
            if (item) copyToClipboard(item.username);
        } else if (copyPasswordBtn) {
            e.stopPropagation();
            const item = state.items.find(i => i.id === copyPasswordBtn.dataset.id);
            if (item) copyToClipboard(item.password);
        } else if (card) {
            selectItem(card.dataset.id);
        }
    });

    // 详情面板按钮
    dom.btnEdit.addEventListener('click', () => {
        if (state.selectedItemId) openAddModal(state.selectedItemId);
    });
    dom.btnFavorite.addEventListener('click', () => {
        if (state.selectedItemId) toggleFavorite(state.selectedItemId);
    });
    dom.btnDelete.addEventListener('click', () => {
        if (state.selectedItemId) deleteItem(state.selectedItemId);
    });
    dom.btnCloseDetail.addEventListener('click', closeDetail);

    // 详情字段复制(委托:值不进 HTML,从内存 item 取,杜绝 XSS)
    dom.detailBody.addEventListener('click', (e) => {
        const btn = e.target.closest('.copy-btn');
        if (!btn) return;
        const item = state.items.find(i => i.id === state.selectedItemId);
        if (item) copyToClipboard(item[btn.dataset.field]);
    });

    // 添加模态框
    dom.closeAddModal.addEventListener('click', closeAddModal);
    dom.btnCancelAdd.addEventListener('click', closeAddModal);
    dom.addForm.addEventListener('submit', handleSaveItem);
    dom.itemType.addEventListener('change', updateTypeFields);
    dom.itemPassword.addEventListener('input', updatePasswordStrength);
    dom.toggleItemPwd.addEventListener('click', () => {
        dom.itemPassword.type = dom.itemPassword.type === 'password' ? 'text' : 'password';
    });
    dom.btnGeneratePwd.addEventListener('click', () => {
        openGeneratorModal();
    });

    // 导入
    dom.btnImport.addEventListener('click', openImportModal);
    dom.closeImportModal.addEventListener('click', closeImportModal);
    dom.importCsvBtn.addEventListener('click', () => handleFileImport('csv'));
    dom.importJsonBtn.addEventListener('click', () => handleFileImport('json'));
    dom.importBitwardenBtn.addEventListener('click', () => handleFileImport('json'));

    // 导出
    dom.btnExport.addEventListener('click', openExportModal);
    dom.closeExportModal.addEventListener('click', closeExportModal);
    dom.exportCsvBtn.addEventListener('click', exportAsCSV);
    dom.exportJsonBtn.addEventListener('click', exportAsJSON);

    // 密码生成器
    dom.btnGenerator.addEventListener('click', openGeneratorModal);
    dom.closeGeneratorModal.addEventListener('click', closeGeneratorModal);
    dom.copyGenerated.addEventListener('click', () => copyToClipboard(dom.generatedPassword.value));
    dom.regenerate.addEventListener('click', generateNewPassword);
    dom.genLength.addEventListener('input', (e) => {
        dom.lengthDisplay.textContent = e.target.value;
        generateNewPassword();
    });
    [dom.genUppercase, dom.genLowercase, dom.genNumbers, dom.genSymbols].forEach(cb => {
        cb.addEventListener('change', generateNewPassword);
    });
    dom.genSeparator?.addEventListener('change', generateNewPassword);
    dom.genCapitalize?.addEventListener('change', generateNewPassword);

    dom.typeBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            dom.typeBtns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            const isPassphrase = btn.dataset.type === 'passphrase';
            dom.passwordOptions.classList.toggle('hidden', isPassphrase);
            dom.passphraseOptions.classList.toggle('hidden', !isPassphrase);
            generateNewPassword();
        });
    });

    dom.btnUsePassword.addEventListener('click', () => {
        if (dom.generatedPassword.value) {
            dom.itemPassword.value = dom.generatedPassword.value;
            updatePasswordStrength();
            closeGeneratorModal();
        }
    });

    // 锁定
    dom.btnLock.addEventListener('click', lockApp);

    // 模态框背景点击关闭
    [dom.modalAdd, dom.modalImport, dom.modalExport, dom.modalGenerator].forEach(modal => {
        modal.addEventListener('click', (e) => {
            if (e.target.classList.contains('modal-overlay')) {
                modal.classList.add('hidden');
            }
        });
    });

    // 卡号格式化
    dom.cardNumber?.addEventListener('input', (e) => {
        let value = e.target.value.replace(/\D/g, '');
        value = value.replace(/(.{4})/g, '$1 ').trim();
        e.target.value = value.substring(0, 19);
    });

    // 有效期格式化
    dom.cardExpiry?.addEventListener('input', (e) => {
        let value = e.target.value.replace(/\D/g, '');
        if (value.length >= 2) {
            value = value.substring(0, 2) + '/' + value.substring(2);
        }
        e.target.value = value.substring(0, 5);
    });
}

// 初始化
function init() {
    // WebCrypto 仅在 secure context(https / localhost / file://)下可用
    if (!window.crypto || !crypto.subtle) {
        dom.loginError.textContent = '当前环境不支持 WebCrypto,请在 https、localhost 或以本地文件方式打开';
        return;
    }
    initLogin();
    initEventListeners();
}

document.addEventListener('DOMContentLoaded', init);
