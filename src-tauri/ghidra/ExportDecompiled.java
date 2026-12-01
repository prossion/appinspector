import java.io.*;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;

public class ExportDecompiled extends GhidraScript {
  public void run() throws Exception {
    String[] args=getScriptArgs(); if(args.length!=1) throw new IllegalArgumentException("output path required");
    try(PrintWriter out=new PrintWriter(new BufferedWriter(new FileWriter(args[0])))) {
      out.println("/* Static Ghidra decompilation of libapp.so. Output is approximate C-like pseudocode. */");
      DecompInterface decompiler=new DecompInterface(); decompiler.openProgram(currentProgram);
      FunctionIterator functions=currentProgram.getFunctionManager().getFunctions(true);
      while(functions.hasNext()&&!monitor.isCancelled()) { Function fn=functions.next(); DecompileResults result=decompiler.decompileFunction(fn,60,monitor); out.println("\n/* "+fn.getName()+" @ "+fn.getEntryPoint()+" */"); if(result.decompileCompleted()&&result.getDecompiledFunction()!=null) out.println(result.getDecompiledFunction().getC()); else out.println("/* decompilation unavailable */"); }
      decompiler.dispose();
    }
  }
}
