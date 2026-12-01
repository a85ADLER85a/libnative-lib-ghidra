from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

program = currentProgram
decomp = DecompInterface()
decomp.openProgram(program)

monitor = ConsoleTaskMonitor()
functions = program.getFunctionManager().getFunctions(True)

output = open("/tmp/decompilation.c", "w")

for function in functions:
    output.write("\n\n/* Function: %s */\n" % function.getName())
    result = decomp.decompileFunction(function, 120, monitor)

    if result.decompileCompleted():
        output.write(result.getDecompiledFunction().getC())
    else:
        output.write("/* Decompilation failed */")

output.close()
decomp.dispose()

print("Decompilation completed")
