const ExcelJS = require('exceljs');
const wb = new ExcelJS.Workbook();

wb.xlsx.readFile('downloads/Web Details/Excel Sheet/FY2023-24.xlsx').then(() => {
  let total = 0;
  wb.worksheets.forEach(ws => {
    const dataRows = ws.rowCount - 2; // minus title row and header row
    const actualRows = Math.max(0, dataRows);
    console.log(ws.name + ': ' + actualRows + ' companies');
    total += actualRows;
    // Print just company names
    for (let r = 3; r <= ws.rowCount; r++) {
      const name = ws.getRow(r).getCell(2).value;
      if (name && String(name).trim()) {
        console.log('  - ' + String(name).trim());
      }
    }
  });
  console.log('\nTOTAL companies: ' + total);
}).catch(e => console.error(e.message));
