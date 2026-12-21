"""Independent accepted closure expectations; raw source values still come from typed packets."""
CASES={
 'frugal-original':('frugal::main',42,{'frugal::main':'main','frugal::half':'half'}),
 'frugal-mutant':('frugal::main',40,{'frugal::main':'main','frugal::half':'half'}),
 'levels':('level_app::main',7,{'level_app::main':'main','inherits::keep':'keep','inherits::same':'same','inherits::seven':'seven'}),
}
IDS={'frugal::main':'9092637590012669649','frugal::half':'2995422880066207725',
     'level_app::main':'12863191670135856992','inherits::keep':'12784851134992457848',
     'inherits::same':'4886855817118531417','inherits::seven':'7466228658086595584'}
PARAMS={'frugal::half':['u8'],'inherits::keep':['u8'],'inherits::same':['u8']}
EDGES={'frugal::main':['frugal::half'],'level_app::main':['inherits::seven','inherits::same','inherits::keep'],
       'inherits::keep':['inherits::same']}
