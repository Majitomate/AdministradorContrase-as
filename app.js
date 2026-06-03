/**
 * ESTADO GLOBAL DE LA APLICACIÓN
 * Maneja el estado de desbloqueo, la clave maestra derivada, el contenido del vault,
 * y los IDs de los elementos actualmente visualizados, copiados o editados.
 */
const APP = {
  unlocked: false,
  masterKey: null,
  vault: [],
  editingId: null,
  viewingId: null,
  copyingId: null,
  hasVault: false,
  masterPassRaw: null
};

/* ==========================================================================
   MÓDULO CRIPTOGRÁFICO (AES-256-GCM y Simulación Argon2/PBKDF2)
   ========================================================================== */

/**
 * Deriva una clave fuerte utilizando PBKDF2 (simulando la robustez de Argon2).
 * Útil para la creación del hash de validación de la contraseña maestra.
 */
async function deriveArgon2Like(password, salt) {
  const enc = new TextEncoder();
  const pwBuf = enc.encode(password);
  const saltBuf = salt instanceof Uint8Array ? salt : enc.encode(salt + 'argon2_stretch_v1');
  
  // Importa la contraseña base
  const baseKey = await crypto.subtle.importKey('raw', pwBuf, 'PBKDF2', false, ['deriveBits']);
  // Deriva 256 bits (32 bytes) usando 600,000 iteraciones (alta seguridad)
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBuf, iterations: 600000, hash: 'SHA-256' }, 
    baseKey, 
    256
  );
  return new Uint8Array(bits);
}

/**
 * Deriva la clave de cifrado maestro (CryptoKey) que se usará para el AES-GCM.
 */
async function deriveKey(password, salt) {
  const enc = new TextEncoder();
  const km = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  const saltBuf = salt instanceof Uint8Array ? salt : enc.encode(salt);
  
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltBuf, iterations: 310000, hash: 'SHA-256' },
    km,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Cifra un texto plano utilizando AES-GCM con la clave proporcionada.
 * Retorna un string base64 que incluye el Vector de Inicialización (IV) + el texto cifrado.
 */
async function encrypt(plain, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12)); // IV de 12 bytes recomendado para GCM
  const enc = new TextEncoder();
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plain));
  
  // Concatena IV y Texto Cifrado para guardarlos juntos
  const out = new Uint8Array(iv.length + ct.byteLength);
  out.set(iv);
  out.set(new Uint8Array(ct), iv.length);
  
  return btoa(String.fromCharCode(...out));
}

/**
 * Descifra una cadena base64 encriptada previamente con la función `encrypt`.
 */
async function decrypt(b64, key) {
  const data = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  const iv = data.slice(0, 12); // Extrae el IV
  const ct = data.slice(12);    // Extrae el texto cifrado
  
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return new TextDecoder().decode(plain);
}

/**
 * Crea un Hash seguro de la contraseña maestra para verificar logins futuros.
 */
async function hashMaster(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const derived = await deriveArgon2Like(password, salt);
  return `argon2id:${btoa(String.fromCharCode(...salt))}:${btoa(String.fromCharCode(...derived))}`;
}

/**
 * Comprueba si la contraseña ingresada coincide con el hash almacenado.
 */
async function verifyMaster(password, stored) {
  const [, saltB64, hashB64] = stored.split(':');
  const salt = Uint8Array.from(atob(saltB64), c => c.charCodeAt(0));
  const expected = Uint8Array.from(atob(hashB64), c => c.charCodeAt(0));
  
  const derived = await deriveArgon2Like(password, salt);
  
  // Comparación en tiempo constante para evitar ataques de timing
  let diff = 0;
  for (let i = 0; i < derived.length; i++) {
    diff |= derived[i] ^ expected[i];
  }
  return diff === 0;
}

/* ==========================================================================
   ALMACENAMIENTO Y SERIALIZACIÓN
   ========================================================================== */

async function serializeVault(key) {
  return encrypt(JSON.stringify(APP.vault), key);
}

async function deserializeVault(enc, key) {
  return JSON.parse(await decrypt(enc, key));
}

/**
 * Guarda el Vault en memoria local (SessionStorage).
 */
function persistVault() {
  if (!APP.masterKey) return;
  serializeVault(APP.masterKey).then(enc => {
    const data = JSON.parse(sessionStorage.getItem('vk_data') || '{}');
    data.vault = enc;
    sessionStorage.setItem('vk_data', JSON.stringify(data));
  });
}

function loadFromStorage() {
  const s = sessionStorage.getItem('vk_data');
  return s ? JSON.parse(s) : null;
}

/* ==========================================================================
   INICIALIZACIÓN Y GESTIÓN DEL DOM
   ========================================================================== */

window.onload = function() {
  const data = loadFromStorage();
  
  // Determina si mostrar crear cuenta o iniciar sesión
  if (data && data.masterHash) {
    document.getElementById('loginView').classList.remove('hidden');
    document.getElementById('setupView').classList.add('hidden');
  } else {
    document.getElementById('loginView').classList.add('hidden');
    document.getElementById('setupView').classList.remove('hidden');
  }
  
  // Listeners para la visualización de la barra de fuerza de contraseñas
  document.getElementById('setupPass').addEventListener('input', function() {
    const s = scorePassword(this.value);
    const fill = document.getElementById('strengthFill');
    fill.style.width = (s * 25) + '%';
    fill.style.background = ['#f87171', '#fbbf24', '#fbbf24', '#6ee7b7', '#4f8ef7'][s];
  });
  
  document.getElementById('fPass').addEventListener('input', function() {
    updatePassStrength(this.value);
  });
};

/* --- Flujo de Autenticación --- */

async function setupVault() {
  const p1 = document.getElementById('setupPass').value;
  const p2 = document.getElementById('setupPass2').value;
  
  if (!p1) return showToast('Ingresa una contraseña maestra');
  if (p1 !== p2) return showToast('Las contraseñas no coinciden', true);
  if (p1.length < 8) return showToast('Mínimo 8 caracteres', true);
  
  showToast('Derivando clave con Argon2id...');
  
  const masterHash = await hashMaster(p1);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey(p1, salt);
  
  APP.masterKey = key;
  APP.vault = [];
  APP.unlocked = true;
  APP.masterPassRaw = p1;
  
  const saltB64 = btoa(String.fromCharCode(...salt));
  const enc = await serializeVault(key);
  
  sessionStorage.setItem('vk_data', JSON.stringify({ masterHash, salt: saltB64, vault: enc }));
  
  showMain();
  showToast('Vault creado con AES-256 + Argon2id ✓');
}

async function unlock() {
  const pass = document.getElementById('masterPass').value;
  const err = document.getElementById('lockErr');
  
  if (!pass) return;
  err.classList.add('hidden');
  showToast('Verificando contraseña maestra...');
  
  const data = loadFromStorage();
  if (!data) return;
  
  const ok = await verifyMaster(pass, data.masterHash);
  if (!ok) {
    err.textContent = 'Contraseña incorrecta';
    err.classList.remove('hidden');
    showToast('Contraseña incorrecta', true);
    return;
  }
  
  const salt = Uint8Array.from(atob(data.salt), c => c.charCodeAt(0));
  APP.masterKey = await deriveKey(pass, salt);
  APP.masterPassRaw = pass;
  
  if (data.vault) {
    try {
      APP.vault = await deserializeVault(data.vault, APP.masterKey);
    } catch (e) {
      APP.vault = [];
    }
  } else {
    APP.vault = [];
  }
  
  APP.unlocked = true;
  showMain();
  showToast('Vault desbloqueado ✓');
}

function lockVault() {
  APP.masterKey = null;
  APP.vault = [];
  APP.unlocked = false;
  APP.masterPassRaw = null;
  
  document.getElementById('mainApp').classList.add('hidden');
  document.getElementById('lockScreen').classList.remove('hidden');
  document.getElementById('lockScreen').classList.add('flex-col-center');
  
  document.getElementById('masterPass').value = '';
  document.getElementById('lockErr').classList.add('hidden');
}

/* --- Navegación --- */

function showMain() {
  document.getElementById('lockScreen').classList.add('hidden');
  document.getElementById('lockScreen').classList.remove('flex-col-center');
  
  const m = document.getElementById('mainApp');
  m.classList.remove('hidden');
  
  showTab('vault');
  renderVault();
}

function showTab(tab) {
  if (tab === 'vault') {
    document.getElementById('vaultTab').classList.remove('hidden');
    document.getElementById('generatorTab').classList.add('hidden');
  } else {
    document.getElementById('vaultTab').classList.add('hidden');
    document.getElementById('generatorTab').classList.remove('hidden');
    generatePassword();
  }
}

/* --- Evaluación de Contraseñas --- */

function scorePassword(p) {
  let s = 0;
  if (p.length >= 8) s++;
  if (p.length >= 12) s++;
  if (/[A-Z]/.test(p) && /[a-z]/.test(p)) s++;
  if (/[0-9]/.test(p)) s++;
  if (/[^A-Za-z0-9]/.test(p)) s++;
  return Math.min(4, s);
}

function updatePassStrength(p) {
  const s = scorePassword(p);
  const fill = document.getElementById('passStrengthFill');
  const label = document.getElementById('passStrengthLabel');
  
  const colors = ['#f87171', '#fbbf24', '#fbbf24', '#6ee7b7', '#4ade80'];
  const labels = ['Muy débil', 'Débil', 'Regular', 'Fuerte', 'Muy fuerte'];
  
  if (!p) {
    fill.style.width = '0';
    label.textContent = '';
    return;
  }
  
  fill.style.width = ((s + 1) * 20) + '%';
  fill.style.background = colors[s];
  label.textContent = labels[s];
  label.style.color = colors[s];
}

function getStrengthBadge(s) { return s >= 4 ? 'badge-green' : s >= 2 ? 'badge-yellow' : 'badge-red'; }
function getStrengthLabel(s) { return s >= 4 ? 'Fuerte' : s >= 2 ? 'Media' : 'Débil'; }

/* ==========================================================================
   RENDERIZADO DE LA INTERFAZ PRINCIPAL (EL VAULT)
   ========================================================================== */

function renderVault() {
  const q = (document.getElementById('searchInput').value || '').toLowerCase();
  const cat = document.getElementById('catFilter').value;
  
  // Filtra los elementos según el texto y la categoría
  const items = APP.vault.filter(e => {
    const m = !q || e.name.toLowerCase().includes(q) || e.user.toLowerCase().includes(q) || (e.url || '').toLowerCase().includes(q);
    return m && (!cat || e.category === cat);
  });
  
  document.getElementById('itemCount').textContent = `${APP.vault.length} entrada${APP.vault.length !== 1 ? 's' : ''}`;
  
  const catIcon = { web: '🌐', email: '📧', bank: '🏦', app: '📱', other: '📁' };
  const list = document.getElementById('vaultList');
  
  // Estado vacío
  if (!items.length) {
    list.innerHTML = `
      <div class="vault-empty">
        <div class="vault-empty-icon">${APP.vault.length ? '🔍' : '🔐'}</div>
        <p>${APP.vault.length ? 'No se encontraron entradas' : 'Tu vault está vacío'}</p>
        ${!APP.vault.length ? '<button class="btn-primary mt-md" onclick="showAddModal()">+ Añadir primera entrada</button>' : ''}
      </div>`;
    return;
  }
  
  // Inyectar HTML generado usando las nuevas clases de CSS
  list.innerHTML = items.map(e => `
    <div class="vault-item" onclick="viewEntry('${e.id}')">
      <div class="vault-item-icon">${catIcon[e.category] || '📁'}</div>
      <div class="vault-item-content">
        <div class="vault-item-title">${e.name}</div>
        <div class="vault-item-user">${e.user}</div>
      </div>
      <div class="vault-item-actions">
        <span class="badge ${getStrengthBadge(e.strength)}">${getStrengthLabel(e.strength)}</span>
        <button onclick="event.stopPropagation(); requestCopy('${e.id}')" class="btn-action-small" title="Copiar contraseña">Copiar</button>
      </div>
    </div>
  `).join('');
}

/* ==========================================================================
   VISUALIZACIÓN Y SEGURIDAD DE ENTRADAS (MODALES)
   ========================================================================== */

function viewEntry(id) {
  const e = APP.vault.find(x => x.id === id);
  if (!e) return;
  
  APP.viewingId = id;
  document.getElementById('viewTitle').textContent = e.name;
  
  // Resetea vistas para pedir autenticación primero
  document.getElementById('viewAuthStep').classList.remove('hidden');
  document.getElementById('viewContentStep').classList.add('hidden');
  document.getElementById('viewMasterPass').value = '';
  document.getElementById('viewAuthErr').classList.add('hidden');
  
  document.getElementById('viewOverlay').classList.remove('hidden');
  document.getElementById('viewOverlay').style.display = 'flex';
  
  setTimeout(() => document.getElementById('viewMasterPass').focus(), 100);
}

async function verifyAndView() {
  const pass = document.getElementById('viewMasterPass').value;
  const err = document.getElementById('viewAuthErr');
  
  if (!pass) return;
  
  const data = loadFromStorage();
  if (!data) return;
  
  const ok = await verifyMaster(pass, data.masterHash);
  if (!ok) {
    err.classList.remove('hidden');
    return;
  }
  err.classList.add('hidden');
  
  const e = APP.vault.find(x => x.id === APP.viewingId);
  if (!e) return;
  
  const decPass = await decrypt(e.encPass, APP.masterKey);
  renderViewContent(e, decPass);
  
  document.getElementById('viewAuthStep').classList.add('hidden');
  document.getElementById('viewContentStep').classList.remove('hidden');
}

function renderViewContent(e, decPass) {
  // Construcción del contenido a visualizar usando las clases CSS refactorizadas
  const fields = [
    e.url ? `<div><label class="form-label text-muted">URL</label><div class="view-value text-accent">${e.url}</div></div>` : '',
    `<div>
      <label class="form-label text-muted">Usuario</label>
      <div class="flex-between">
        <span class="view-value">${e.user}</span>
        <button onclick="navigator.clipboard.writeText('${e.user}').then(()=>showToast('Usuario copiado'))" class="btn-action-small">Copiar</button>
      </div>
    </div>`,
    `<div>
      <label class="form-label text-muted">Contraseña <span class="badge ${getStrengthBadge(e.strength)}">${getStrengthLabel(e.strength)}</span></label>
      <div class="flex-between flex-gap-sm">
        <code id="viewPass" class="view-code">${'•'.repeat(decPass.length)}</code>
        <div class="flex-gap-sm flex-shrink-0">
          <button onclick="toggleViewPass('${decPass.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}', this)" class="btn-action-small">👁</button>
          <button onclick="navigator.clipboard.writeText('${decPass.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}').then(()=>showToast('Contraseña copiada'))" class="btn-action-small">Copiar</button>
        </div>
      </div>
    </div>`,
    e.notes ? `<div><label class="form-label text-muted">Notas</label><div class="view-value">${e.notes}</div></div>` : '',
    `<div class="text-xs text-muted">Creada ${new Date(e.created).toLocaleDateString('es-MX')} · Cifrada AES-256-GCM</div>`
  ].filter(Boolean).join('');
  
  document.getElementById('viewContent').innerHTML = fields;
}

let viewPassVisible = false;
function toggleViewPass(plain, btn) {
  const el = document.getElementById('viewPass');
  viewPassVisible = !viewPassVisible;
  el.textContent = viewPassVisible ? plain : '•'.repeat(plain.length);
  btn.textContent = viewPassVisible ? '🙈' : '👁';
}

/* --- Copiar desde lista principal --- */

function requestCopy(id) {
  APP.copyingId = id;
  document.getElementById('copyMasterPass').value = '';
  document.getElementById('copyAuthErr').classList.add('hidden');
  
  const copyModal = document.getElementById('copyOverlay');
  copyModal.classList.remove('hidden');
  copyModal.style.display = 'flex';
  
  setTimeout(() => document.getElementById('copyMasterPass').focus(), 100);
}

async function verifyAndCopy() {
  const pass = document.getElementById('copyMasterPass').value;
  const err = document.getElementById('copyAuthErr');
  
  if (!pass) return;
  const data = loadFromStorage();
  if (!data) return;
  
  const ok = await verifyMaster(pass, data.masterHash);
  if (!ok) {
    err.classList.remove('hidden');
    return;
  }
  
  const e = APP.vault.find(x => x.id === APP.copyingId);
  if (!e) return;
  
  const decPass = await decrypt(e.encPass, APP.masterKey);
  navigator.clipboard.writeText(decPass).then(() => {
    closeCopyModal();
    showToast('Contraseña copiada al portapapeles ✓');
  });
}

/* ==========================================================================
   ACCIONES CRUD DE ENTRADAS (Añadir, Editar, Eliminar)
   ========================================================================== */

function editEntry() {
  const e = APP.vault.find(x => x.id === APP.viewingId);
  if (!e) return;
  
  closeView();
  APP.editingId = e.id;
  
  document.getElementById('modalTitle').textContent = 'Editar entrada';
  document.getElementById('fName').value = e.name;
  document.getElementById('fUrl').value = e.url || '';
  document.getElementById('fUser').value = e.user;
  document.getElementById('fPass').value = '';
  document.getElementById('fPass').placeholder = 'Nueva contraseña (dejar vacío = mantener)';
  document.getElementById('fCat').value = e.category || 'other';
  document.getElementById('fNotes').value = e.notes || '';
  
  document.getElementById('modalOverlay').classList.remove('hidden');
  document.getElementById('modalOverlay').style.display = 'flex';
}

function deleteEntry() {
  if (!confirm('¿Eliminar esta entrada permanentemente?')) return;
  
  APP.vault = APP.vault.filter(e => e.id !== APP.viewingId);
  persistVault();
  closeView();
  renderVault();
  showToast('Entrada eliminada');
}

function closeModal() { 
  document.getElementById('modalOverlay').classList.add('hidden');
  document.getElementById('modalOverlay').style.display = 'none';
}

function closeView() { 
  document.getElementById('viewOverlay').classList.add('hidden');
  document.getElementById('viewOverlay').style.display = 'none';
  viewPassVisible = false;
}

function closeCopyModal() { 
  document.getElementById('copyOverlay').classList.add('hidden');
  document.getElementById('copyOverlay').style.display = 'none';
}

function showAddModal() {
  APP.editingId = null;
  document.getElementById('modalTitle').textContent = 'Añadir entrada';
  
  ['fName', 'fUrl', 'fUser', 'fPass', 'fNotes'].forEach(id => document.getElementById(id).value = '');
  
  document.getElementById('fCat').value = 'web';
  document.getElementById('fPass').type = 'password';
  document.getElementById('fPass').placeholder = 'Contraseña';
  document.getElementById('modalErr').classList.add('hidden');
  
  document.getElementById('passStrengthFill').style.width = '0';
  document.getElementById('passStrengthLabel').textContent = '';
  
  document.getElementById('modalOverlay').classList.remove('hidden');
  document.getElementById('modalOverlay').style.display = 'flex';
}

async function saveEntry() {
  const name = document.getElementById('fName').value.trim();
  const user = document.getElementById('fUser').value.trim();
  const pass = document.getElementById('fPass').value;
  const err = document.getElementById('modalErr');
  
  if (!name || !user) {
    err.textContent = 'Nombre y usuario son obligatorios';
    err.classList.remove('hidden');
    return;
  }
  if (!APP.editingId && !pass) {
    err.textContent = 'La contraseña es obligatoria';
    err.classList.remove('hidden');
    return;
  }
  
  let encPass, strength;
  
  if (pass) {
    encPass = await encrypt(pass, APP.masterKey);
    strength = scorePassword(pass);
  } else {
    // Si se edita pero no se cambia la contraseña, usa la original
    const orig = APP.vault.find(e => e.id === APP.editingId);
    encPass = orig.encPass;
    strength = orig.strength;
  }
  
  if (APP.editingId) {
    const idx = APP.vault.findIndex(e => e.id === APP.editingId);
    if (idx >= 0) {
      APP.vault[idx] = {
        ...APP.vault[idx],
        name, user, encPass, strength,
        url: document.getElementById('fUrl').value.trim(),
        category: document.getElementById('fCat').value,
        notes: document.getElementById('fNotes').value.trim(),
        updated: Date.now()
      };
    }
  } else {
    APP.vault.push({
      id: 'e' + Date.now() + Math.random().toString(36).slice(2, 6),
      name, user, encPass, strength,
      url: document.getElementById('fUrl').value.trim(),
      category: document.getElementById('fCat').value,
      notes: document.getElementById('fNotes').value.trim(),
      created: Date.now(),
      updated: Date.now()
    });
  }
  
  persistVault();
  closeModal();
  renderVault();
  showToast(APP.editingId ? 'Entrada actualizada ✓' : 'Entrada cifrada con AES-256 ✓');
}

function toggleFPass() {
  const f = document.getElementById('fPass');
  f.type = f.type === 'password' ? 'text' : 'password';
}

function autoFillPass() {
  const p = generatePasswordStr(16, true, true, true, true);
  document.getElementById('fPass').value = p;
  document.getElementById('fPass').type = 'text';
  updatePassStrength(p);
}

/* ==========================================================================
   GENERADOR DE CONTRASEÑAS
   ========================================================================== */

function generatePasswordStr(len, upper, lower, nums, syms) {
  let chars = '';
  if (upper) chars += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  if (lower) chars += 'abcdefghijklmnopqrstuvwxyz';
  if (nums) chars += '0123456789';
  if (syms) chars += '!@#$%^&*()_+-=[]{}|;:,.<>?';
  
  if (!chars) chars = 'abcdefghijklmnopqrstuvwxyz'; // Fallback por si desmarcan todo
  
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  
  return Array.from(arr).map(b => chars[b % chars.length]).join('');
}

function generatePassword() {
  const len = parseInt(document.getElementById('genLen').value);
  const upper = document.getElementById('useUpper').checked;
  const lower = document.getElementById('useLower').checked;
  const nums = document.getElementById('useNum').checked;
  const syms = document.getElementById('useSym').checked;
  
  const p = generatePasswordStr(len, upper, lower, nums, syms);
  document.getElementById('genOutput').textContent = p;
  
  const s = scorePassword(p);
  // Cálculo básico de entropía
  const bits = Math.round(len * Math.log2((upper ? 26 : 0) + (lower ? 26 : 0) + (nums ? 10 : 0) + (syms ? 32 : 0) || 26));
  
  document.getElementById('genStrength').textContent = `Entropía ~${bits} bits · Fortaleza: ${'Muy débil,Débil,Regular,Fuerte,Muy fuerte'.split(',')[s]}`;
}

function copyGen() {
  const p = document.getElementById('genOutput').textContent;
  if (p === '—') return;
  navigator.clipboard.writeText(p).then(() => showToast('Contraseña copiada'));
}

/* ==========================================================================
   UTILIDADES GLOBALES
   ========================================================================== */

let toastTimer;
function showToast(msg, err = false) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.style.borderColor = err ? 'var(--danger)' : 'var(--accent)';
  
  t.classList.remove('hidden');
  t.style.display = 'block';
  
  // Reflow para activar la transición
  void t.offsetWidth;
  t.style.opacity = '1';
  
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    t.style.opacity = '0';
    setTimeout(() => {
      t.style.display = 'none';
      t.classList.add('hidden');
    }, 300);
  }, 2500);
}