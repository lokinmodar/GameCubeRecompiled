#!/usr/bin/env python3
"""
Ghidra script to export function and symbol information for GCRecomp
Run this script in Ghidra to export analysis data to JSON
"""

import json
import os
from ghidra.program.model.symbol import SymbolType
from ghidra.app.decompiler import DecompInterface

def export_functions():
    """Export all function information"""
    functions = []
    func_manager = currentProgram.getFunctionManager()
    
    for func in func_manager.getFunctions(True):
        entry_point = func.getEntryPoint()
        body = func.getBody()
        
        # Get function signature
        calling_convention = func.getCallingConvention()
        if calling_convention:
            calling_convention = calling_convention.getName()
        else:
            calling_convention = "default"
        
        # Get parameters
        parameters = []
        for param in func.getParameters():
            param_type = param.getDataType()
            parameters.append({
                "name": param.getName(),
                "type": str(param_type),
                "offset": param.getStackOffset() if param.isStackVariable() else None,
            })
        
        # Get return type
        return_type = func.getReturnType()
        return_type_str = str(return_type) if return_type else None
        
        # Get local variables
        local_vars = []
        for var in func.getLocalVariables():
            local_vars.append({
                "name": var.getName(),
                "type": str(var.getDataType()),
                "offset": var.getStackOffset() if var.isStackVariable() else 0,
                "address": str(var.getMinAddress()),
            })
        
        # Address-set ranges are byte intervals. They may be discontinuous
        # and may contain shared blocks below the function entry point.
        body_ranges = []
        for interval in body.getAddressRanges():
            body_ranges.append({
                "start": int(interval.getMinAddress().getOffset()),
                "end": int(interval.getMaxAddress().getOffset()) + 1,
            })
        
        functions.append({
            "address": str(entry_point),
            "name": func.getName(),
            "size": body.getNumAddresses(),
            "calling_convention": calling_convention,
            "parameters": parameters,
            "return_type": return_type_str,
            "local_variables": local_vars,
            "body_ranges": body_ranges,
        })
    
    return functions

def export_symbols():
    """Export all symbol information"""
    symbols = []
    symbol_table = currentProgram.getSymbolTable()
    
    for symbol in symbol_table.getAllSymbols(True):
        addr = symbol.getAddress()
        if addr is None:
            continue
        
        symbol_type = "Unknown"
        kind = symbol.getSymbolType()
        if kind == SymbolType.FUNCTION:
            symbol_type = "Function"
        elif kind in (SymbolType.PARAMETER, SymbolType.LOCAL_VAR, SymbolType.GLOBAL_VAR):
            symbol_type = "Data"
        elif kind == SymbolType.LABEL:
            symbol_type = "Label"
        
        symbols.append({
            "address": str(addr),
            "name": symbol.getName(),
            "type": symbol_type,
            "namespace": symbol.getParentNamespace().getName() if symbol.getParentNamespace() else None,
        })
    
    return symbols

def export_decompiled_code():
    """Export decompiled C code for functions"""
    decompiled = {}
    func_manager = currentProgram.getFunctionManager()
    decompiler = DecompInterface()
    decompiler.openProgram(currentProgram)
    
    for func in func_manager.getFunctions(True):
        entry_point = func.getEntryPoint()
        result = decompiler.decompileFunction(func, 30, None)
        
        if result.decompileCompleted():
            decompiled[str(entry_point)] = {
                "c_code": result.getDecompiledFunction().getC(),
                "high_function": str(result.getHighFunction()),
            }
    
    return decompiled

def main():
    """Main export function"""
    output_dir = os.getenv("GHIDRA_EXPORT_DIR", "/tmp/ghidra_export")
    if not os.path.isdir(output_dir):
        os.makedirs(output_dir)
    
    print("Exporting functions...")
    functions = export_functions()
    with open(os.path.join(output_dir, "functions.json"), "w") as f:
        json.dump(functions, f, indent=2)
    
    print("Exporting symbols...")
    symbols = export_symbols()
    with open(os.path.join(output_dir, "symbols.json"), "w") as f:
        json.dump(symbols, f, indent=2)
    
    decompiled = {}
    if os.getenv("GHIDRA_EXPORT_METADATA_ONLY") != "1":
        print("Exporting decompiled code...")
        decompiled = export_decompiled_code()
    with open(os.path.join(output_dir, "decompiled.json"), "w") as f:
        json.dump(decompiled, f, indent=2)
    
    print(f"Export complete! Files written to {output_dir}")
    print(f"  - functions.json: {len(functions)} functions")
    print(f"  - symbols.json: {len(symbols)} symbols")
    print(f"  - decompiled.json: {len(decompiled)} decompiled functions")

if __name__ == "__main__":
    main()

