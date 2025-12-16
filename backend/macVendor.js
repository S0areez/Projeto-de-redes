const fs = require('fs');
const path = require('path');

const OUI_DIR = path.join(__dirname, 'oui');
const OUI_FILES = [
  path.join(OUI_DIR, 'oui_mal.csv'),
  path.join(OUI_DIR, 'oui_mam.csv'),
];
let ouiMap = null;

function loadOUIFromCSV() {
  if (ouiMap) return ouiMap;

  ouiMap = {};
  for (const filePath of OUI_FILES) {
    try {
      console.log(`DEBUG: Loading OUI file: ${filePath}`);
      const data = fs.readFileSync(filePath, 'utf8');
      const lines = data.split('\n');

      for (const line of lines) {
        const cleanedLine = line.replace(/\r$/, ''); // Remove carriage return
        // O formato CSV é geralmente "Registry","Assignment","Organization Name","Organization Address"
        // Precisamos do "Assignment" (OUI) e "Organization Name"
        const parts = cleanedLine.split(',');
        if (parts.length >= 3) {
          const assignment = parts[1] ? parts[1].replace(/"/g, '').trim() : '';
          const organizationName = parts[2] ? parts[2].replace(/"/g, '').trim() : '';

          if (assignment && organizationName && assignment.length === 6) {
            ouiMap[assignment] = organizationName;
          }
        }
      }
    } catch (error) {
      console.error(`Error loading OUI file ${filePath}: ${error.message}`);
    }
  }
  console.log(`DEBUG: OUI Map size: ${Object.keys(ouiMap).length}`);
  return ouiMap;
}

function getVendor(mac) {
  if (!mac) return 'N/A';
  const clean = mac.replace(/[:-]/g, '').toUpperCase();
  const prefix = clean.substring(0, 6);

  // Check for Locally Administered Addresses (LAA)
  // A MAC address is LAA if the second least significant bit (U/L bit) of the first byte is 1.
  // This means the first byte (hex) will have its second digit (from left) as 2, 6, A, or E.
  const firstByteHex = clean.substring(0, 2);
  const firstByteInt = parseInt(firstByteHex, 16);
  if ((firstByteInt & 0x02) !== 0) {
    return 'Endereço Privado/Aleatório';
  }

  const map = loadOUIFromCSV();
  return map[prefix] || 'Desconhecido';
}

module.exports = { getVendor };