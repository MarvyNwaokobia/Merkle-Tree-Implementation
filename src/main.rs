mod merkle_tree;
use merkle_tree::{MerkleTree, Direction};

fn main() {
    println!("{}", "=".repeat(64));
    println!("          Merkle Tree – Demo  (SHA-256, depth=3)");
    println!("{}", "=".repeat(64));

    let mut tree = MerkleTree::new(3);
    println!("Created tree: depth={}, capacity={}", tree.depth, tree.capacity);

    let items: &[&str] = &["alice", "bob", "carol", "dave", "eve"];
    let mut indices = Vec::new();
    for item in items {
        let idx = tree.add(item.as_bytes()).expect("add failed");
        indices.push(idx);
        println!("  add('{}') → leaf index {}", item, idx);
    }

    tree.display(true);
    let root = tree.root_bytes();
    println!("Root hash : {}\n", hex::encode(root));

    let target_idx = 2usize;
    let target_val = items[target_idx];
    let proof = tree.get_proof(target_idx).expect("proof failed");

    println!("Proof for leaf {} ('{}'):", target_idx, target_val);
    for (step, ps) in proof.iter().enumerate() {
        println!(
            "  step {}: sibling on {:<5}  →  {}…",
            step,
            ps.direction.to_string(),
            &hex::encode(ps.hash)[..16]
        );
    }

    let valid = MerkleTree::verify_proof(target_val.as_bytes(), target_idx, &proof, &root);
    println!(
        "\nVerification result: {}\n",
        if valid { "PASS ✓" } else { "FAIL ✗" }
    );

    println!("Updating leaf 1: 'bob' → 'bobby' …");
    tree.update(1, b"bobby").expect("update failed");

    let new_root = tree.root_bytes();
    println!("New root  : {}", hex::encode(new_root));
    println!("Root changed: {}", root != new_root);

    let new_proof = tree.get_proof(target_idx).expect("proof failed");
    let valid_new = MerkleTree::verify_proof(
        target_val.as_bytes(),
        target_idx,
        &new_proof,
        &new_root,
    );
    println!(
        "Re-verification of leaf {} with updated root: {}\n",
        target_idx,
        if valid_new { "PASS ✓" } else { "FAIL ✗" }
    );

    tree.display(true);

    println!("--- Tamper test: verify 'carol' proof against wrong root ---");
    let wrong_root = [0u8; 32];   
    let rejected = MerkleTree::verify_proof(
        target_val.as_bytes(),
        target_idx,
        &new_proof,
        &wrong_root,
    );
    println!(
        "Tampered root verification: {}\n",
        if rejected { "PASS ✓ (unexpected!)" } else { "FAIL ✗ (correctly rejected)" }
    );

    println!("--- Proof structure for leaf {} ---", target_idx);
    for ps in &new_proof {
        let side = if ps.direction == Direction::Left { "LEFT " } else { "RIGHT" };
        println!("  [{side}]  {}", hex::encode(ps.hash));
    }
}
