
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
from ghidra.program.model.symbol import SymbolType

program = currentProgram
listing = program.getListing()
symbol_table = program.getSymbolTable()
function_manager = program.getFunctionManager()
memory = program.getMemory()

monitor = ConsoleTaskMonitor()

base = "/tmp/"

# 1. Decompiled C
decomp = DecompInterface()
decomp.openProgram(program)

functions = function_manager.getFunctions(True)
output = open(base + "decompilation.c", "w")

for function in functions:
    output.write("\n\n/* Function: %s | Address: %s */\n" %
                 (function.getName(), function.getEntryPoint()))

    result = decomp.decompileFunction(function, 120, monitor)

    if result.decompileCompleted():
        output.write(result.getDecompiledFunction().getC())
    else:
        output.write("/* Decompilation failed */")

output.close()
decomp.dispose()

# 2. Functions
output = open(base + "functions.txt", "w")
for function in function_manager.getFunctions(True):
    output.write("%s\t%s\n" %
                 (function.getEntryPoint(), function.getName()))
output.close()

# 3. Strings
output = open(base + "strings.txt", "w")
data_iter = listing.getDefinedData(True)

for data in data_iter:
    if data.hasStringValue():
        output.write("%s\t%s\n" %
                     (data.getAddress(), data.getValue()))

output.close()

# 4. Imports
output = open(base + "imports.txt", "w")
for symbol in symbol_table.getExternalSymbols():
    output.write("%s\t%s\n" %
                 (symbol.getAddress(), symbol.getName()))
output.close()

# 5. Exports
output = open(base + "exports.txt", "w")
for symbol in symbol_table.getAllSymbols(True):
    if symbol.isExternalEntryPoint():
        output.write("%s\t%s\n" %
                     (symbol.getAddress(), symbol.getName()))
output.close()

# 6. All symbols
output = open(base + "symbols.txt", "w")
for symbol in symbol_table.getAllSymbols(True):
    output.write("%s\t%s\t%s\n" %
                 (symbol.getAddress(), symbol.getName(),
                  symbol.getSymbolType()))
output.close()

print("All reports generated successfully")
