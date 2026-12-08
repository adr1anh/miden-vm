//! Prepared execution shared by the VM and precompile registries.

/// Memory budgeting reads only static widths and the registry’s quotient capacity.
pub(crate) struct Metadata {
    pub widths: (usize, usize, usize),
    pub degrees: miden_stark::air::ConstraintDegrees,
    pub descriptor: miden_utils_sync::LazyLock<miden_stark::air::AirDescriptor<miden_core::Felt>>,
}

/// Keep the prepared expressions in a fixed-size array for the selected source variant.
/// Symbolic sinks and concrete sessions both dispatch to the same generated row function.
macro_rules! define_dispatch {
    ($wrapper:ident, $source:ident, $prepared:ident;
        $($variant:ident => ($precompute:ident, $eval:ident, $terms:ident)),+ $(,)?
    ) => {
        /// Expressions prepared for one pass of a particular AIR.
        pub enum $prepared<E> {
            $($variant([E; generated::$terms]),)+
        }

        impl LiftedAir<Felt> for $wrapper {
            fn spec(&self) -> miden_stark::air::AirSpec<'_, Felt> {
                descriptors::get(self.0).descriptor.spec().as_borrowed()
            }

            fn trace_widths(&self) -> (usize, usize, usize) {
                descriptors::get(self.0).widths
            }

            fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Felt>> {
                self.0.preprocessed_trace()
            }
        }

        impl AirKernel<Felt> for $wrapper {
            type Prepared<B: Algebra<Felt>, E: Algebra<B>> = $prepared<E>;

            fn prepare<B: Algebra<Felt>, E: Algebra<B>>(
                &self,
                inputs: UniformInputs<'_, B, E>,
            ) -> $prepared<E> {
                match self.0 {
                    $($source::$variant => $prepared::$variant(generated::$precompute(inputs)),)+
                }
            }

            fn eval_row<S: miden_stark::air::AssertionSink<F = Felt>>(
                &self,
                frame: &miden_stark::air::Frame<'_, S>,
                inputs: miden_stark::air::Inputs<'_, S>,
                sink: &mut S,
                prepared: &$prepared<S::ExtExpr>,
            ) {
                match (self.0, prepared) {
                    $(($source::$variant, $prepared::$variant(terms)) => {
                        generated::$eval(frame, inputs, sink, terms);
                    },)+
                    _ => panic!("prepared expressions belong to a different AIR variant"),
                }
            }

            fn descriptor(&self) -> Cow<'_, miden_stark::air::AirDescriptor<Felt>> {
                Cow::Borrowed(&descriptors::get(self.0).descriptor)
            }

            fn constraint_degree(&self) -> ConstraintDegrees {
                descriptors::get(self.0).degrees
            }
        }
    };
}

pub(crate) use define_dispatch;
