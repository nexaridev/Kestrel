export type Preference={default:boolean|number|string;type:'boolean'|'number'|'string';description:string;group:string;min?:number;max?:number;choices?:string[]};
export const schema:Record<string,Preference>={
 'workspace.hideEmptyTabs':{default:true,type:'boolean',description:'Hide the tab strip when no file or settings tabs are open.',group:'Workspace'},
 'workspace.recentFiles':{default:3,type:'number',min:0,max:20,description:'Number of recent files shown below the welcome screen.',group:'Workspace'},
 'appearance.shortcutHints':{default:true,type:'boolean',description:'Show keyboard shortcut badges.',group:'Appearance'},
 'appearance.panelBorders':{default:true,type:'boolean',description:'Show subtle borders between workspace panels.',group:'Appearance'},
 'appearance.statusVersion':{default:true,type:'boolean',description:'Show the Kestrel version in the status bar.',group:'Appearance'},
 'appearance.scrollbarWidth':{default:10,type:'number',min:6,max:20,description:'Width of workspace scrollbars in pixels.',group:'Appearance'},
 'editor.lineHeight':{default:165,type:'number',min:120,max:240,description:'Editor line height as a percentage of font size.',group:'Editor'},
 'editor.cursorWidth':{default:2,type:'number',min:1,max:5,description:'Editor cursor width in pixels.',group:'Editor'},
 'editor.selectionStrength':{default:35,type:'number',min:10,max:80,description:'Selection background opacity in percent.',group:'Editor'},
 'console.historyEntries':{default:100,type:'number',min:10,max:1000,description:'Commands retained in Workspace history.',group:'Console'},
 'console.transcriptEntries':{default:50,type:'number',min:10,max:500,description:'Command results retained in the Workspace console.',group:'Console'},
 'console.fontSize':{default:12,type:'number',min:10,max:24,description:'Workspace console text size in pixels.',group:'Console'},
 'network.keepConsoleOpen':{default:true,type:'boolean',description:'Wait for Enter after a native network tool exits.',group:'Network'},
 'network.showHelp':{default:true,type:'boolean',description:'Show CLI help when launching a tool. DBHound opens its own interactive menu.',group:'Network'},
 'network.confirmLaunch':{default:true,type:'boolean',description:'Confirm target ownership or permission before opening a network console.',group:'Network'},
 'network.showUnavailable':{default:true,type:'boolean',description:'Show launcher buttons for network tools that are not installed.',group:'Network'},
 'network.showDescriptions':{default:true,type:'boolean',description:'Show short tool descriptions in the Network Hound launcher.',group:'Network'},
 'network.consoleText':{default:'Default',type:'string',choices:['Default','Cyan','Green'],description:'Text colour in newly opened Windows consoles.',group:'Network'},

 'explorer.dependencies':{default:true,type:'boolean',description:'Show dependency modules in the Explorer.',group:'Explorer'},
 'explorer.standardLibrary':{default:true,type:'boolean',description:'Show Python standard-library modules.',group:'Explorer'},
 'explorer.resources':{default:true,type:'boolean',description:'Show bundled images, libraries and other resources.',group:'Explorer'},
 'graph.staggerChains':{default:true,type:'boolean',description:'Stagger long linear chains so blocks do not form one narrow column.',group:'Graph'},
 'graph.edgeLabels':{default:true,type:'boolean',description:'Label arrows with their control-flow role.',group:'Graph'},
 'graph.backgroundGrid':{default:true,type:'boolean',description:'Show a subtle alignment grid behind blocks.',group:'Graph'},
 'editor.activeLine':{default:true,type:'boolean',description:'Highlight the current editor line.',group:'Editor'},
 'editor.fontFamily':{default:'Consolas',type:'string',choices:['Consolas','Cascadia Code','Courier New'],description:'Monospace font for source and bytecode.',group:'Editor'},
 'console.rememberPresets':{default:true,type:'boolean',description:'Save custom console presets on this device.',group:'Console'},
 'risk.includeDependencies':{default:false,type:'boolean',description:'Scan bundled dependencies and standard-library modules as well as application code. Can produce many generic API indicators.',group:'Risk scan'},
 'risk.maxMiB':{default:64,type:'number',min:8,max:256,description:'Maximum bytes inspected by the static risk scanner; coverage gaps are reported.',group:'Risk scan'},
 'risk.maxFindings':{default:150,type:'number',min:20,max:1000,description:'Maximum evidence records shown in a risk report.',group:'Risk scan'},
 'appearance.motion':{default:true,type:'boolean',description:'Animate interface transitions. System reduced-motion preferences take priority.',group:'Appearance'},
 'editor.fontSize':{default:13,type:'number',min:10,max:24,description:'Code editor font size in pixels.',group:'Editor'},
 'editor.tabSize':{default:4,type:'number',min:2,max:8,description:'Visual width of tab characters.',group:'Editor'},
 'editor.wordWrap':{default:false,type:'boolean',description:'Wrap long lines in code and bytecode views.',group:'Editor'},
 'editor.lineNumbers':{default:true,type:'boolean',description:'Display line numbers beside code.',group:'Editor'},
 'graph.direction':{default:'TB',type:'string',choices:['TB','LR'],description:'Arrange control flow from top to bottom or left to right.',group:'Graph'},
 'graph.nodeSpacing':{default:85,type:'number',min:30,max:240,description:'Minimum spacing between graph nodes.',group:'Graph'},
 'graph.rankSpacing':{default:105,type:'number',min:40,max:260,description:'Distance between graph levels.',group:'Graph'},
 'graph.summaryLines':{default:7,type:'number',min:3,max:16,description:'Maximum summary lines shown inside a graph block.',group:'Graph'},
 'graph.minimap':{default:true,type:'boolean',description:'Show a small overview in the graph corner.',group:'Graph'},
 'graph.legend':{default:true,type:'boolean',description:'Show the control-flow edge colour legend.',group:'Graph'},
 'analysis.blockInstructions':{default:32,type:'number',min:8,max:200,description:'Split long Python blocks into display segments of approximately this many instructions.',group:'Analysis'},
 'analysis.defaultEngine':{default:'native',type:'string',choices:['native','auto','pycdc'],description:'Default Python recovery engine for newly opened modules.',group:'Analysis'},
 'backend.timeoutSeconds':{default:180,type:'number',min:30,max:600,description:'Maximum time for one backend request. Changing this affects new requests.',group:'Backend'},
 'backend.outputMiB':{default:32,type:'number',min:8,max:64,description:'Maximum JSON output accepted from a backend request.',group:'Backend'},
 'workspace.restoreBuffers':{default:true,type:'boolean',description:'Restore autosaved edits when their module is reopened.',group:'Workspace'},
 'workspace.autosaveDelay':{default:600,type:'number',min:250,max:5000,description:'Delay in milliseconds before saving workspace state.',group:'Workspace'}
};
export const defaults=()=>Object.fromEntries(Object.entries(schema).map(([key,p])=>[key,p.default]));
export function validate(key:string,value:unknown){
 const pref=schema[key];if(!pref)throw new Error('Unknown preference.');
 if(typeof value!==pref.type)throw new Error(`Expected ${pref.type}.`);
 if(pref.type==='number'&&(!Number.isInteger(value)||(value as number)<pref.min!||(value as number)>pref.max!))throw new Error(`Choose an integer from ${pref.min} to ${pref.max}.`);
 if(pref.choices&&!pref.choices.includes(value as string))throw new Error('Unsupported preference value.');
 return value as boolean|number|string;
}
